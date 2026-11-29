use std::collections::HashMap;
use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::sync::{Arc, RwLock};
use std::thread::JoinHandle;

use tracing::{info, warn};
use uuid::Uuid;
use windows::core::{GUID, PCWSTR, PWSTR};
use windows::Win32::Foundation::{ERROR_ALREADY_EXISTS, ERROR_SUCCESS, WIN32_ERROR};
use windows::Win32::System::Diagnostics::Etw::{
    CloseTrace, ControlTraceW, EnableTraceEx2, OpenTraceW, ProcessTrace, StartTraceW,
    CONTROLTRACE_HANDLE, EVENT_CONTROL_CODE_ENABLE_PROVIDER, EVENT_RECORD,
    EVENT_TRACE_CONTROL_STOP, EVENT_TRACE_LOGFILEW, EVENT_TRACE_LOGFILEW_0,
    EVENT_TRACE_LOGFILEW_1, EVENT_TRACE_PROPERTIES, EVENT_TRACE_REAL_TIME_MODE,
    PROCESSTRACE_HANDLE, PROCESS_TRACE_MODE_EVENT_RECORD, PROCESS_TRACE_MODE_REAL_TIME,
    TRACE_LEVEL_INFORMATION, WNODE_FLAG_TRACED_GUID,
};

use crate::engine::ServiceEngine;

/// `Microsoft-Windows-DNS-Client` ETW provider GUID (`{1C95126E-7EEA-49A9-A3FE-A378B03DDB4D}`).
const DNS_CLIENT_PROVIDER: GUID = GUID::from_u128(0x1c95126e_7eea_49a9_a3fe_a378b03ddb4d);

/// `QueryInitiated` (3006) and `QueryCompleted` (3008) both begin their payload
/// with the null-terminated UTF-16 `QueryName` string and carry the calling `ProcessId`
/// in `EventHeader.ProcessId`.
const DNS_EVENT_QUERY_INITIATED: u16 = 3006;
const DNS_EVENT_QUERY_COMPLETED: u16 = 3008;

const SESSION_NAME: &str = "CurbDnsEtwSession";

/// Shared map of currently running exact-hash PIDs -> `rule_id` observed by the ETW callback.
pub type HashPidMap = Arc<RwLock<HashMap<u32, Uuid>>>;

struct EtwCallbackContext {
    engine: ServiceEngine,
    hash_pids: HashPidMap,
}

/// Real-time ETW consumer for `Microsoft-Windows-DNS-Client` that records domains
/// queried by active hash-verified apps so app updates continue working seamlessly.
pub struct DnsEtwWatcher {
    session_handle: CONTROLTRACE_HANDLE,
    trace_handle: PROCESSTRACE_HANDLE,
    thread: Option<JoinHandle<()>>,
    // Kept alive until `ProcessTrace` exits and the thread is joined.
    _ctx: Box<EtwCallbackContext>,
}

unsafe impl Send for DnsEtwWatcher {}

fn wide_null(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
}

fn alloc_properties_buffer(session_name_wide: &[u16]) -> Vec<u8> {
    let header_size = std::mem::size_of::<EVENT_TRACE_PROPERTIES>();
    let name_bytes = session_name_wide.len() * std::mem::size_of::<u16>();
    let total_size = header_size + name_bytes + 64;
    let mut buf = vec![0u8; total_size];
    unsafe {
        let props = &mut *(buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES);
        props.Wnode.BufferSize = total_size as u32;
        props.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        props.Wnode.ClientContext = 1; // QPC clock resolution
        props.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
        props.LoggerNameOffset = header_size as u32;
        let dst = buf.as_mut_ptr().add(header_size) as *mut u16;
        std::ptr::copy_nonoverlapping(session_name_wide.as_ptr(), dst, session_name_wide.len());
    }
    buf
}

fn stop_session_by_name(session_name_wide: &[u16]) {
    let mut props_buf = alloc_properties_buffer(session_name_wide);
    unsafe {
        let _ = ControlTraceW(
            CONTROLTRACE_HANDLE::default(),
            PCWSTR(session_name_wide.as_ptr()),
            props_buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES,
            EVENT_TRACE_CONTROL_STOP,
        );
    }
}

unsafe extern "system" fn event_record_callback(record: *mut EVENT_RECORD) {
    if record.is_null() {
        return;
    }
    let rec = &*record;
    let event_id = rec.EventHeader.EventDescriptor.Id;
    if event_id != DNS_EVENT_QUERY_INITIATED && event_id != DNS_EVENT_QUERY_COMPLETED {
        return;
    }
    if rec.UserContext.is_null() || rec.UserData.is_null() || rec.UserDataLength < 4 {
        return;
    }

    let ctx = &*(rec.UserContext as *const EtwCallbackContext);
    let pid = rec.EventHeader.ProcessId;
    let rule_id = match ctx.hash_pids.read() {
        Ok(map) => match map.get(&pid).copied() {
            Some(id) => id,
            None => return,
        },
        Err(_) => return,
    };

    // Parse leading null-terminated UTF-16 `QueryName` from UserData.
    let u16_len = (rec.UserDataLength as usize) / 2;
    let slice = std::slice::from_raw_parts(rec.UserData as *const u16, u16_len);
    let nul_pos = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
    if nul_pos == 0 {
        return;
    }
    let domain = String::from_utf16_lossy(&slice[..nul_pos]);
    ctx.engine.record_observed_domain(rule_id, &domain);
}

impl DnsEtwWatcher {
    /// Starts the real-time `Microsoft-Windows-DNS-Client` ETW session on a background thread.
    pub fn start(engine: ServiceEngine, hash_pids: HashPidMap) -> Result<Self, String> {
        let session_wide = wide_null(SESSION_NAME);

        // Clean up any leftover session from a prior crash.
        stop_session_by_name(&session_wide);

        let mut props_buf = alloc_properties_buffer(&session_wide);
        let mut session_handle = CONTROLTRACE_HANDLE::default();
        let status = unsafe {
            StartTraceW(
                &mut session_handle,
                PCWSTR(session_wide.as_ptr()),
                props_buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES,
            )
        };
        if status != ERROR_SUCCESS && status != ERROR_ALREADY_EXISTS {
            return Err(format!("StartTraceW failed: {:?}", status));
        }

        let enable_status = unsafe {
            EnableTraceEx2(
                session_handle,
                &DNS_CLIENT_PROVIDER,
                EVENT_CONTROL_CODE_ENABLE_PROVIDER.0,
                TRACE_LEVEL_INFORMATION as u8,
                u64::MAX,
                0,
                0,
                None,
            )
        };
        if enable_status != ERROR_SUCCESS {
            stop_session_by_name(&session_wide);
            return Err(format!("EnableTraceEx2 failed: {:?}", enable_status));
        }

        let mut ctx = Box::new(EtwCallbackContext { engine, hash_pids });
        let ctx_ptr: *mut std::ffi::c_void = (&mut *ctx as *mut EtwCallbackContext).cast();

        let mut logger_name = session_wide.clone();
        let mut logfile = EVENT_TRACE_LOGFILEW {
            LoggerName: PWSTR(logger_name.as_mut_ptr()),
            Anonymous1: EVENT_TRACE_LOGFILEW_0 {
                ProcessTraceMode: PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD,
            },
            Anonymous2: EVENT_TRACE_LOGFILEW_1 {
                EventRecordCallback: Some(event_record_callback),
            },
            Context: ctx_ptr,
            ..Default::default()
        };

        let trace_handle = unsafe { OpenTraceW(&mut logfile) };
        if trace_handle.Value == u64::MAX {
            stop_session_by_name(&session_wide);
            return Err("OpenTraceW failed (INVALID_PROCESSTRACE_HANDLE)".into());
        }

        let handle_raw = trace_handle.Value;
        let thread = std::thread::Builder::new()
            .name("curb-etw-dns".into())
            .spawn(move || {
                let handles = [PROCESSTRACE_HANDLE { Value: handle_raw }];
                let res: WIN32_ERROR = unsafe { ProcessTrace(&handles, None, None) };
                if res != ERROR_SUCCESS {
                    warn!("DNS ETW ProcessTrace exited with {:?}", res);
                }
            })
            .map_err(|e| {
                unsafe {
                    let _ = CloseTrace(trace_handle);
                }
                stop_session_by_name(&session_wide);
                format!("Failed to spawn ETW consumer thread: {e}")
            })?;

        info!("Started Windows DNS-Client ETW watcher for hash-verified domain learning");
        Ok(Self {
            session_handle,
            trace_handle,
            thread: Some(thread),
            _ctx: ctx,
        })
    }
}

impl Drop for DnsEtwWatcher {
    fn drop(&mut self) {
        let session_wide = wide_null(SESSION_NAME);
        let mut props_buf = alloc_properties_buffer(&session_wide);
        unsafe {
            let _ = ControlTraceW(
                self.session_handle,
                PCWSTR::null(),
                props_buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES,
                EVENT_TRACE_CONTROL_STOP,
            );
            let _ = CloseTrace(self.trace_handle);
        }
        if let Some(h) = self.thread.take() {
            let _ = h.join();
        }
    }
}
