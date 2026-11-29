//! The curb-relay recipe's own files, checked with the same code the device uses.

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use nodo_install::{Permission, Permissions};
use nodo_manifest::{HealthCheck, Manifest, Outbound};
use nodo_settings::{env_file, load_settings, Installed, InstalledPackage, Limits, SettingValue, Value};

fn files() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packages/curb-relay/files")
}

fn manifest() -> Manifest {
    let text = std::fs::read_to_string(files().join("manifest.toml")).unwrap();
    Manifest::parse(&text.replace("@VERSION@", "0.4.21")).unwrap()
}

#[test]
fn the_manifest_passes_feed_validation_and_names_its_files() {
    let m = manifest();
    assert_eq!(m.id, "curb-relay");
    assert_eq!(m.exec[0], "bin/curb-relay");
    assert!(files().join("curb-relay").exists());
    assert!(m.needs.is_empty(), "curb-relay needs no other service");
    assert!(m.storage.encrypted, "backup blobs are stored in encrypted storage");
    assert_eq!(m.network.outbound, Outbound::None, "curb-relay makes no outbound connections");
    assert_eq!(m.web[0].upstream, "127.0.0.1:8448");
    assert!(
        m.exec.windows(2).any(|w| w == ["--listen", "127.0.0.1:8448"]),
        "loopback only"
    );
    assert_eq!(
        m.health,
        Some(HealthCheck::Http {
            url: "http://127.0.0.1:8448/health".into()
        })
    );
    let p = Permissions::of(&m, &[]);
    assert!(!p.granted.contains(&Permission::OutboundInternet));
    assert!(!p.granted.contains(&Permission::UnencryptedStorage));
}

#[test]
fn settings_load_and_resolve_with_defaults() {
    let source = std::fs::read_to_string(files().join("settings.lua")).unwrap();
    let loaded = load_settings(&source, Limits::default()).unwrap();
    let schema = loaded.schema().clone();

    let mut installed = Installed::default();
    installed.packages.insert(
        "curb-relay".into(),
        InstalledPackage {
            manifest: manifest(),
            schema,
            values: BTreeMap::new(),
        },
    );
    let resolved = installed.resolve("curb-relay").unwrap();
    assert!(resolved.dependencies.is_empty() && resolved.network.is_empty());
    assert_eq!(resolved.values["enable_backup"], Value::Bool(true));
    assert_eq!(resolved.values["max_backup_bytes"], Value::String("1048576".into()));
    assert!(loaded.validate_values(&resolved.values).is_empty());
    env_file(&resolved.values).unwrap();

    let mut bad = resolved.values.clone();
    bad.insert("max_backup_bytes".into(), Value::String("0".into()));
    assert_eq!(loaded.validate_values(&bad).len(), 1);
}

/// Runs the launcher with a stand-in binary that prints what it was given.
fn launch(env: &[(&str, &str)]) -> (bool, String, String) {
    let dir = tempfile::tempdir().unwrap();
    let (bin, libexec, home) = (
        dir.path().join("bin"),
        dir.path().join("libexec"),
        dir.path().join("home"),
    );
    for d in [&bin, &libexec, &home] {
        std::fs::create_dir(d).unwrap();
    }
    std::fs::copy(files().join("curb-relay"), bin.join("curb-relay")).unwrap();
    let stand_in = libexec.join("curb-relay");
    std::fs::write(
        &stand_in,
        "#!/bin/sh\nfor a do echo \"arg:$a\"; done\necho \"nodo:$(env | grep -c '^NODO_')\"\n",
    )
    .unwrap();
    std::fs::set_permissions(&stand_in, std::fs::Permissions::from_mode(0o755)).unwrap();
    let mut command = Command::new("sh");
    command
        .arg(bin.join("curb-relay"))
        .arg("--listen")
        .arg("127.0.0.1:8448");
    command
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", &home);
    for (k, v) in env {
        command.env(k, v);
    }
    let out = command.output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout).replace(home.to_str().unwrap(), "$HOME");
    (
        out.status.success(),
        stdout,
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn the_launcher_maps_settings_onto_relay_options() {
    let (ok, out, err) = launch(&[("NODO_ENABLE_BACKUP", "true"), ("NODO_MAX_BACKUP_BYTES", "2097152")]);
    assert!(ok, "{err}");
    assert_eq!(
        out,
        "arg:--max-backup-bytes\narg:2097152\narg:--backup-dir\narg:$HOME/backups\n\
         arg:--listen\narg:127.0.0.1:8448\nnodo:0\n"
    );

    let (ok, out, err) = launch(&[("NODO_ENABLE_BACKUP", "false")]);
    assert!(ok, "{err}");
    assert_eq!(
        out,
        "arg:--no-backup\narg:--listen\narg:127.0.0.1:8448\nnodo:0\n"
    );
}

#[test]
fn the_launcher_refuses_invalid_max_backup_bytes() {
    let (ok, out, err) = launch(&[("NODO_MAX_BACKUP_BYTES", "abc")]);
    assert!(!ok && out.is_empty() && err.contains("max_backup_bytes"), "{err}");
}
