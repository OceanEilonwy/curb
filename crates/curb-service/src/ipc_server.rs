use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tracing::info;

use curb_core::ipc::{IpcRequest, IpcResponse};

use crate::engine::ServiceEngine;
use crate::multi_user::MultiUserHub;

/// Starts the IPC server:
/// - Windows: Named Pipe `\\.\pipe\curb-ipc`
/// - Non-Windows (dev): Unix domain socket `/tmp/curb-ipc.sock`
///
/// Each incoming client connection is authenticated by the OS kernel (`SO_PEERCRED` on Linux,
/// `GetNamedPipeClientProcessId` + `TokenUser` SID on Windows) and routed to that OS user's
/// isolated [`ServiceEngine`] tenant inside [`MultiUserHub`].
pub async fn run_ipc_server(
    hub: MultiUserHub,
    shutdown: tokio::sync::watch::Receiver<bool>,
) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        run_windows_pipe_server(hub, shutdown).await
    }

    #[cfg(not(windows))]
    {
        run_unix_socket_server(hub, shutdown).await
    }
}

const MAX_IPC_LINE_BYTES: usize = 256 * 1024;

async fn handle_stream<S>(stream: S, engine: ServiceEngine, root_data_dir: std::path::PathBuf)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::AsyncReadExt;

    let (reader, mut writer) = tokio::io::split(stream);
    let mut reader = BufReader::new(reader);
    let mut buf = Vec::with_capacity(1024);

    loop {
        buf.clear();
        let n = match (&mut reader)
            .take((MAX_IPC_LINE_BYTES + 1) as u64)
            .read_until(b'\n', &mut buf)
            .await
        {
            Ok(0) => break,
            Ok(n) => n,
            Err(_) => break,
        };

        if n > MAX_IPC_LINE_BYTES && !buf.ends_with(b"\n") {
            let err_resp = IpcResponse::Error {
                message: "IPC request exceeds maximum allowed size.".into(),
            };
            if let Ok(mut serialized) = serde_json::to_string(&err_resp) {
                serialized.push('\n');
                let _ = writer.write_all(serialized.as_bytes()).await;
            }
            break;
        }

        let Ok(line) = std::str::from_utf8(&buf) else {
            let err_resp = IpcResponse::Error {
                message: "Malformed IPC request: invalid UTF-8".into(),
            };
            if let Ok(mut serialized) = serde_json::to_string(&err_resp) {
                serialized.push('\n');
                let _ = writer.write_all(serialized.as_bytes()).await;
            }
            break;
        };

        if line.trim().is_empty() {
            continue;
        }
        let response = match serde_json::from_str::<IpcRequest>(line) {
            Ok(IpcRequest::RelayForward {
                relay_url,
                from_peer_id,
                target_peer_id,
                payload,
            }) => match curb_p2p::forward_relay_frame(
                &relay_url,
                &from_peer_id,
                &target_peer_id,
                &payload,
            )
            .await
            {
                Ok(reply_payload) => IpcResponse::RelayForwarded {
                    payload: reply_payload,
                },
                Err(e) => IpcResponse::Error {
                    message: e.to_string(),
                },
            },
            Ok(IpcRequest::RelayFetchInvite { relay_url, slot_id }) => {
                match curb_p2p::fetch_invite_descriptor_b64(&relay_url, &slot_id).await {
                    Ok(blob_b64) => IpcResponse::RelayInviteData { blob_b64 },
                    Err(e) => IpcResponse::Error {
                        message: e.to_string(),
                    },
                }
            }
            Ok(IpcRequest::RelayClaimInvite {
                relay_url,
                slot_id,
                from_peer_id,
                payload,
            }) => match curb_p2p::submit_invite_claim(
                &relay_url,
                &slot_id,
                &from_peer_id,
                &payload,
            )
            .await
            {
                Ok(()) => IpcResponse::Ok,
                Err(e) => IpcResponse::Error {
                    message: e.to_string(),
                },
            },
            Ok(IpcRequest::RelayCheckPresence {
                relay_url,
                peer_ids,
            }) => match curb_p2p::fetch_peers_presence(&relay_url, &peer_ids).await {
                Ok(peers) => IpcResponse::RelayPresence { peers },
                Err(e) => IpcResponse::Error {
                    message: e.to_string(),
                },
            },
            Ok(IpcRequest::CheckForUpdate) => {
                match crate::updater::handle_check_for_update().await {
                    Ok(info) => IpcResponse::UpdateStatus { info },
                    Err(message) => IpcResponse::Error { message },
                }
            }
            Ok(IpcRequest::ApplyUpdate) => {
                match crate::updater::handle_apply_update(root_data_dir.clone()).await {
                    Ok(result) => IpcResponse::UpdateApplied { result },
                    Err(message) => IpcResponse::Error { message },
                }
            }
            Ok(req) => {
                let eng = engine.clone();
                tokio::task::spawn_blocking(move || eng.handle_request(req))
                    .await
                    .unwrap_or_else(|e| IpcResponse::Error {
                        message: format!("Internal service error: {e}"),
                    })
            }
            Err(e) => IpcResponse::Error {
                message: format!("Malformed IPC request: {e}"),
            },
        };
        if let Ok(mut serialized) = serde_json::to_string(&response) {
            serialized.push('\n');
            if writer.write_all(serialized.as_bytes()).await.is_err() {
                break;
            }
        }
    }
}

#[cfg(windows)]
fn windows_pipe_client_user(
    pipe: &tokio::net::windows::named_pipe::NamedPipeServer,
) -> Option<curb_core::user::OsUserKey> {
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::System::Pipes::GetNamedPipeClientProcessId;

    let mut pid: u32 = 0;
    let ok = unsafe {
        GetNamedPipeClientProcessId(HANDLE(pipe.as_raw_handle()), &mut pid).is_ok()
    };
    if !ok || pid == 0 {
        return None;
    }
    curb_games::process::pid_owner_user(pid)
}

#[cfg(windows)]
async fn run_windows_pipe_server(
    hub: MultiUserHub,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> std::io::Result<()> {
    use curb_core::ipc::WINDOWS_PIPE_NAME;
    use tokio::net::windows::named_pipe::ServerOptions;
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{LocalFree, HLOCAL};
    use windows::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};

    /// RAII wrapper for a Win32 security descriptor allocated by
    /// `ConvertStringSecurityDescriptorToSecurityDescriptorW`.
    ///
    /// Grants Full Control to SYSTEM (`SY`) and Administrators (`BA`), and Read/Write
    /// to local Authenticated Users (`AU`) so the non-elevated `curb-app` tray UI can
    /// communicate with `CurbService` (which enforces Argon2 password + session auth
    /// on every state-changing IPC request). Remote SMB clients are rejected via
    /// `reject_remote_clients(true)`.
    struct PipeSecurityDescriptor {
        raw: PSECURITY_DESCRIPTOR,
    }

    // SAFETY: The immutable self-relative SECURITY_DESCRIPTOR buffer is never mutated
    // after creation and is only freed in Drop.
    unsafe impl Send for PipeSecurityDescriptor {}
    unsafe impl Sync for PipeSecurityDescriptor {}

    impl PipeSecurityDescriptor {
        fn new() -> std::io::Result<Self> {
            let sddl: Vec<u16> = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;AU)\0"
                .encode_utf16()
                .collect();
            let mut sd = PSECURITY_DESCRIPTOR::default();
            unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    PCWSTR(sddl.as_ptr()),
                    SDDL_REVISION_1,
                    &mut sd,
                    None,
                )
            }
            .map_err(|e| std::io::Error::other(format!("Failed to build pipe DACL: {e}")))?;
            Ok(Self { raw: sd })
        }

        fn create_pipe(
            &self,
            first_instance: bool,
        ) -> std::io::Result<tokio::net::windows::named_pipe::NamedPipeServer> {
            let mut sa = SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: self.raw.0,
                bInheritHandle: false.into(),
            };
            let mut opts = ServerOptions::new();
            opts.first_pipe_instance(first_instance)
                .reject_remote_clients(true);
            unsafe {
                opts.create_with_security_attributes_raw(
                    WINDOWS_PIPE_NAME,
                    (&mut sa as *mut SECURITY_ATTRIBUTES).cast(),
                )
            }
        }
    }

    impl Drop for PipeSecurityDescriptor {
        fn drop(&mut self) {
            if !self.raw.0.is_null() {
                unsafe {
                    let _ = LocalFree(Some(HLOCAL(self.raw.0)));
                }
            }
        }
    }

    let sec = PipeSecurityDescriptor::new()?;
    info!("Curb IPC server listening on Named Pipe {WINDOWS_PIPE_NAME}");
    let mut server = sec.create_pipe(true)?;

    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    info!("Curb IPC server shutting down");
                    return Ok(());
                }
            }
            res = server.connect() => {
                res?;
                let connected = server;
                server = sec.create_pipe(false)?;

                let eng = match windows_pipe_client_user(&connected) {
                    Some(key) => hub
                        .engine_for_user(&key)
                        .unwrap_or_else(|_| hub.fallback_engine().clone()),
                    None => hub.fallback_engine().clone(),
                };
                let root_dir = hub.root_data_dir().to_path_buf();
                tokio::spawn(async move {
                    handle_stream(connected, eng, root_dir).await;
                });
            }
        }
    }
}

#[cfg(not(windows))]
async fn run_unix_socket_server(
    hub: MultiUserHub,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;
    use tokio::net::UnixListener;

    #[cfg(target_os = "linux")]
    let socket_path = curb_linux::default_unix_socket_path();
    #[cfg(not(target_os = "linux"))]
    let socket_path = curb_core::ipc::DEV_UNIX_SOCKET_PATH;
    if let Some(parent) = Path::new(socket_path).parent() {
        let _ = std::fs::create_dir_all(parent);
        let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o755));
    }

    let _ = std::fs::remove_file(socket_path);
    let listener = UnixListener::bind(socket_path)?;
    // Allow unprivileged desktop users (`curb-app`) to connect to the IPC socket;
    // all state-changing IPC calls enforce Argon2id password + session token auth.
    let _ = std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o666));
    info!("Curb IPC server listening on {socket_path}");

    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    info!("Curb IPC server shutting down");
                    let _ = std::fs::remove_file(socket_path);
                    return Ok(());
                }
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _)) => {
                        let eng = match stream.peer_cred() {
                            Ok(cred) => {
                                let key = curb_core::user::OsUserKey::linux_uid(cred.uid());
                                hub.engine_for_user(&key)
                                    .unwrap_or_else(|_| hub.fallback_engine().clone())
                            }
                            Err(_) => hub.fallback_engine().clone(),
                        };
                        let root_dir = hub.root_data_dir().to_path_buf();
                        tokio::spawn(async move {
                            handle_stream(stream, eng, root_dir).await;
                        });
                    }
                    Err(e) => tracing::warn!("IPC accept error: {e}"),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn rejects_oversized_ipc_line_without_oom() {
        let dir = std::env::temp_dir().join(format!("curb_ipc_limit_{}", uuid::Uuid::new_v4()));
        let engine = ServiceEngine::new(dir.clone()).unwrap();

        let (mut client, server) = tokio::io::duplex(512 * 1024);
        let dir_clone = dir.clone();
        let srv_task = tokio::spawn(async move {
            handle_stream(server, engine, dir_clone).await;
        });

        let huge = vec![b'a'; MAX_IPC_LINE_BYTES + 1024];
        let _ = client.write_all(&huge).await;
        let _ = client.shutdown().await;

        let mut resp = String::new();
        let _ = client.read_to_string(&mut resp).await;
        srv_task.await.unwrap();

        assert!(
            resp.contains("exceeds maximum allowed size"),
            "expected size limit error, got: {resp}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
