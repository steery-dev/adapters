//! Shared SSH input validation, RFC 4253 public-key parsing, collision-free atomic TOFU
//! `known_hosts` pinning, and safe OpenSSH option path quoting for `daytona` and `boat`.

use std::fs::OpenOptions;
use std::io::{ErrorKind, Write as _};
use std::net::IpAddr;
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use base64::Engine as _;
use sha2::{Digest, Sha256};

use crate::{NetScope, check_hostname_policy, is_allowed_ip, resolve_checked};

/// OpenSSH public key algorithms accepted for host-key pinning.
const ALLOWED_KEY_TYPES: &[&str] = &[
    "ssh-ed25519",
    "ssh-rsa",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "sk-ssh-ed25519@openssh.com",
    "sk-ecdsa-sha2-nistp256@openssh.com",
];

/// Bound on each address tried where a host resolves to several.
const DIAL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Validates an SSH username or access token: `^[A-Za-z0-9._-]+$` with no leading `-`.
pub fn validate_user<'a>(user: &'a str, label: &str) -> Result<&'a str, String> {
    if user.is_empty() || user.len() > 256 {
        return Err(format!("{label} is empty or too long"));
    }
    if user.starts_with('-')
        || !user
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(format!("{label} contains disallowed characters"));
    }
    Ok(user)
}

/// Validates an SSH host syntactically (non-unspecified IP literal or strict RFC 1123
/// hostname with no leading `-`, whitespace, control chars, or numeric/hex TLD tricks).
pub fn validate_host(host: &str) -> Result<&str, String> {
    if host.is_empty() || host.len() > 253 || host.starts_with('-') {
        return Err(format!("invalid SSH host {host:?}"));
    }
    if host.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(format!("invalid SSH host {host:?}"));
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        if ip.is_unspecified() {
            return Err(format!("invalid SSH host {host:?}"));
        }
        return Ok(host);
    }
    let mut last = "";
    for label in host.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(format!("invalid SSH host {host:?}"));
        }
        last = label;
    }
    if last.bytes().all(|b| b.is_ascii_digit())
        || last.starts_with("0x")
        || last.starts_with("0X")
    {
        return Err(format!("invalid SSH host {host:?}"));
    }
    Ok(host)
}

/// Validates an SSH host both syntactically and against `scope` (blocking loopback,
/// RFC1918, link-local, and cloud metadata targets unless `scope == NetScope::AllowPrivate`).
pub fn validate_target_host(host: &str, scope: NetScope) -> Result<&str, String> {
    validate_host(host)?;
    if let Ok(ip) = host.parse::<IpAddr>() {
        if !is_allowed_ip(ip, scope) {
            return Err(format!("SSH host {host:?} targets a disallowed IP address"));
        }
        return Ok(host);
    }
    let lower = host.trim_end_matches('.').to_ascii_lowercase();
    check_hostname_policy(&lower, "SSH host", scope, false)?;
    Ok(host)
}

/// Validates an SSH host syntactically, applies `scope`, and verifies every DNS-resolved
/// IP against `scope`, returning the first reachable verified IP so `ssh` dials it directly
/// with no DNS-rebinding TOCTOU window and preserves multi-address failover.
pub async fn verify_target_host(host: &str, port: u16, scope: NetScope) -> Result<IpAddr, String> {
    validate_target_host(host, scope)?;
    let addrs = resolve_checked(host, port, scope)
        .await
        .map_err(|e| format!("SSH host {host:?}: {e}"))?;
    pick_reachable_addr(host, &addrs).await
}

async fn pick_reachable_addr(host: &str, addrs: &[std::net::SocketAddr]) -> Result<IpAddr, String> {
    if let [only] = addrs {
        return Ok(only.ip());
    }
    let mut last = "DNS lookup returned no addresses".to_owned();
    for addr in addrs {
        match tokio::time::timeout(DIAL_TIMEOUT, tokio::net::TcpStream::connect(addr)).await {
            Ok(Ok(_)) => return Ok(addr.ip()),
            Ok(Err(err)) => last = format!("{addr}: {err}"),
            Err(_) => last = format!("{addr}: no answer in {} s", DIAL_TIMEOUT.as_secs()),
        }
    }
    Err(format!("SSH host {host:?}: {last}"))
}

/// Validates a single-line `<key-type> <base64>[ <comment>]` SSH host key, parses the
/// RFC 4253 wire-format key blob to verify algorithm match and structural integrity, and
/// returns canonical `<key-type> <base64>` with any trailing comment stripped.
pub fn validate_host_key(raw: &str) -> Result<String, String> {
    if raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err("SSH host key contains control characters or newlines".into());
    }
    let trimmed = raw.trim_matches(' ');
    if trimmed.is_empty() || trimmed.starts_with(['@', '#', '-']) {
        return Err("SSH host key is empty or starts with a disallowed marker".into());
    }
    let parts: Vec<&str> = trimmed.split(' ').filter(|part| !part.is_empty()).collect();
    if parts.len() < 2 {
        return Err("SSH host key must be `<key-type> <base64>`".into());
    }
    let (key_type, key_b64) = (parts[0], parts[1]);
    if !ALLOWED_KEY_TYPES.contains(&key_type) {
        return Err(format!("SSH host key type {key_type:?} is not allowed"));
    }
    if key_b64.is_empty()
        || !key_b64
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
    {
        return Err("SSH host key is not valid base64".into());
    }
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(key_b64)
        .map_err(|_| "SSH host key is not valid base64".to_owned())?;
    verify_rfc4253_blob(key_type, &decoded)?;
    Ok(format!("{key_type} {key_b64}"))
}

fn read_ssh_string<'a>(buf: &mut &'a [u8]) -> Option<&'a [u8]> {
    if buf.len() < 4 {
        return None;
    }
    let len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    *buf = &buf[4..];
    if buf.len() < len {
        return None;
    }
    let (value, rest) = buf.split_at(len);
    *buf = rest;
    Some(value)
}

fn verify_rfc4253_blob(key_type: &str, blob: &[u8]) -> Result<(), String> {
    let mut cursor = blob;
    let wire_type = read_ssh_string(&mut cursor)
        .ok_or_else(|| "SSH host key blob is truncated".to_owned())?;
    if wire_type != key_type.as_bytes() {
        return Err("SSH host key blob algorithm does not match declared key type".into());
    }
    let valid = match key_type {
        "ssh-ed25519" => {
            read_ssh_string(&mut cursor).is_some_and(|pk| pk.len() == 32) && cursor.is_empty()
        }
        "ssh-rsa" => {
            let e_ok = read_ssh_string(&mut cursor).is_some_and(|e| !e.is_empty());
            let n_ok = read_ssh_string(&mut cursor).is_some_and(|n| n.len() >= 128);
            e_ok && n_ok && cursor.is_empty()
        }
        "ecdsa-sha2-nistp256" => check_ecdsa(&mut cursor, b"nistp256", 65) && cursor.is_empty(),
        "ecdsa-sha2-nistp384" => check_ecdsa(&mut cursor, b"nistp384", 97) && cursor.is_empty(),
        "ecdsa-sha2-nistp521" => check_ecdsa(&mut cursor, b"nistp521", 133) && cursor.is_empty(),
        "sk-ssh-ed25519@openssh.com" => {
            let pk_ok = read_ssh_string(&mut cursor).is_some_and(|pk| pk.len() == 32);
            let app_ok = read_ssh_string(&mut cursor).is_some_and(|app| !app.is_empty());
            pk_ok && app_ok && cursor.is_empty()
        }
        "sk-ecdsa-sha2-nistp256@openssh.com" => {
            let ecdsa_ok = check_ecdsa(&mut cursor, b"nistp256", 65);
            let app_ok = read_ssh_string(&mut cursor).is_some_and(|app| !app.is_empty());
            ecdsa_ok && app_ok && cursor.is_empty()
        }
        _ => false,
    };
    if !valid {
        return Err(format!("SSH host key blob is not a valid {key_type} public key"));
    }
    Ok(())
}

fn check_ecdsa(cursor: &mut &[u8], curve: &[u8], point_len: usize) -> bool {
    let curve_ok = read_ssh_string(cursor).is_some_and(|c| c == curve);
    let q_ok = read_ssh_string(cursor).is_some_and(|q| q.len() == point_len && q[0] == 0x04);
    curve_ok && q_ok
}

/// Collision-free SHA-256 hex file name and matching `HostKeyAlias` for host `id`.
pub fn host_key_alias(prefix: &str, id: &str) -> Result<(String, String), String> {
    if id.is_empty() {
        return Err("host id must not be empty".into());
    }
    let digest = Sha256::digest(id.as_bytes());
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    let alias = format!("{prefix}-{hex}");
    Ok((hex, alias))
}

/// Atomically pins `canonical_key` under `alias` in `file` on first connect (TOFU, mode
/// 0600) via temp file + `sync_all` + `hard_link` + unlink so concurrent first connects
/// never race and crashes never leave empty pin files. Refuses silent host-key swaps.
pub fn pin_host_key(file: &Path, id: &str, alias: &str, canonical_key: &str) -> Result<(), String> {
    let parent = file
        .parent()
        .ok_or_else(|| format!("pin path {} has no parent folder", file.display()))?;
    let stem = file
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("pin path {} has no file name", file.display()))?;
    let entry = format!("{alias} {canonical_key}\n");
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".{stem}.tmp.{}.{seq}", std::process::id()));
    let write_tmp = (|| -> std::io::Result<()> {
        let mut handle = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        handle.write_all(entry.as_bytes())?;
        handle.sync_all()
    })();
    if let Err(err) = write_tmp {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!(
            "the host key of {id} was not written to {}: {err}",
            file.display()
        ));
    }
    let linked = std::fs::hard_link(&tmp, file);
    let _ = std::fs::remove_file(&tmp);
    match linked {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == ErrorKind::AlreadyExists => {
            verify_pinned_key(file, id, alias, canonical_key)
        }
        Err(err) => Err(format!(
            "the host key of {id} was not pinned at {}: {err}",
            file.display()
        )),
    }
}

fn verify_pinned_key(
    file: &Path,
    id: &str,
    alias: &str,
    canonical_key: &str,
) -> Result<(), String> {
    let existing = std::fs::read_to_string(file).map_err(|e| {
        format!(
            "the pinned host key of {id} in {} does not read: {e}",
            file.display()
        )
    })?;
    let mut lines = existing.lines().filter(|line| !line.trim().is_empty());
    let Some(first) = lines.next() else {
        return Err(format!(
            "the pinned host key file {} for {id} is empty; remove it manually to re-pin",
            file.display()
        ));
    };
    if lines.next().is_some() {
        return Err(format!(
            "the pinned host key file {} for {id} has unexpected extra lines",
            file.display()
        ));
    }
    let Some((existing_alias, rest)) = first.split_once(' ') else {
        return Err(format!(
            "the pinned host key file {} for {id} is malformed",
            file.display()
        ));
    };
    let pinned = validate_host_key(rest).map_err(|_| {
        format!(
            "the pinned host key file {} for {id} is malformed",
            file.display()
        )
    })?;
    if existing_alias != alias || pinned != canonical_key {
        return Err(format!(
            "host key for {id} changed from pinned key; refusing silent host-key swap (if the host was legitimately rebuilt, delete {} or recreate the host)",
            file.display()
        ));
    }
    let _ = std::fs::set_permissions(file, std::fs::Permissions::from_mode(0o600));
    Ok(())
}

/// Removes the pinned `known_hosts` file for host `id` inside `base_dir/known_hosts`.
pub fn remove_pin(base_dir: &Path, id: &str) {
    if let Ok((name, _)) = host_key_alias("steery", id) {
        let _ = std::fs::remove_file(base_dir.join("known_hosts").join(name));
    }
}

/// Formats an OpenSSH path option (`UserKnownHostsFile`, `IdentityFile`) with `%` escaped
/// as `%%`, `${` environment expansion rejected, and unconditional double quotes.
pub fn path_option(option: &str, path: &Path) -> Result<String, String> {
    let raw = path
        .to_str()
        .ok_or_else(|| format!("{option} path is not valid UTF-8"))?;
    if raw.contains(['"', '\n', '\r', '\0']) || raw.contains("${") {
        return Err(format!("{option} path contains disallowed characters"));
    }
    let escaped = raw.replace('%', "%%");
    Ok(format!("{option}=\"{escaped}\""))
}

/// Creates `dir` if missing and enforces mode `0700`.
pub fn private_dir(dir: &Path) -> Result<(), String> {
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(|e| format!("{} was not made: {e}", dir.display()))?;
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("{} was not kept private: {e}", dir.display()))
}

/// One argument as a POSIX shell reads it back.
pub fn quote(arg: &str) -> String {
    let plain = !arg.is_empty()
        && arg
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_/.:=@%+,-".contains(&byte));
    if plain {
        arg.to_owned()
    } else {
        format!("'{}'", arg.replace('\'', r"'\''"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY1: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMsNpqIr3RU3sC+JBURm+b5x1L2k+zp0KbLhnmdAcikf";
    const KEY2: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJ419sgD/KMhlOOqU3wiXmMqgyWyCF4S2nFD8h5WwGFt";

    #[test]
    fn validates_rfc4253_host_key_structure() {
        assert_eq!(validate_host_key(KEY1).unwrap(), KEY1);
        assert_eq!(validate_host_key(KEY2).unwrap(), KEY2);
        // Optional single-line trailing comment (e.g. from ssh_host_ed25519_key.pub) is stripped.
        assert_eq!(
            validate_host_key(&format!("{KEY1} root@sandbox-1")).unwrap(),
            KEY1
        );
        for bad in [
            "ssh-ed25519 QUJD",
            "ssh-ed25519 AAAA",
            &format!("{KEY1}\n@cert-authority * {KEY2}"),
            &format!("@cert-authority * {KEY1}"),
            "unknown-type AAAAC3NzaC1lZDI1NTE5AAAAIMsNpqIr3RU3sC+JBURm+b5x1L2k+zp0KbLhnmdAcikf",
        ] {
            assert!(validate_host_key(bad).is_err(), "must reject {bad:?}");
        }
    }

    #[test]
    fn host_key_alias_is_collision_free() {
        let (a1, _) = host_key_alias("steery-boat", "a/1").unwrap();
        let (a2, _) = host_key_alias("steery-boat", "a_1").unwrap();
        let (b1, _) = host_key_alias("steery-boat", "bx_Ab").unwrap();
        let (b2, _) = host_key_alias("steery-boat", "bx_aB").unwrap();
        assert_ne!(a1, a2);
        assert_ne!(b1, b2);
        assert_eq!(a1.len(), 64);
    }

    #[test]
    fn escapes_ssh_path_options_safely() {
        assert_eq!(
            path_option("UserKnownHostsFile", Path::new("/tmp/a%h b/known_hosts")).unwrap(),
            "UserKnownHostsFile=\"/tmp/a%%h b/known_hosts\""
        );
        assert!(path_option("IdentityFile", Path::new("/tmp/${HOME}/id")).is_err());
        assert!(path_option("IdentityFile", Path::new("/tmp/\"bad\"/id")).is_err());
    }

    #[test]
    fn atomic_pin_handles_concurrent_first_connects_and_refuses_swaps() {
        let dir = std::env::temp_dir().join(format!(
            "steery-netguard-pin-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        private_dir(&dir).unwrap();
        let (name, alias) = host_key_alias("steery-boat", "bx_1").unwrap();
        let file = dir.join(&name);

        let handles: Vec<_> = (0..16)
            .map(|_| {
                let file = file.clone();
                let alias = alias.clone();
                std::thread::spawn(move || pin_host_key(&file, "bx_1", &alias, KEY1))
            })
            .collect();
        for handle in handles {
            handle.join().unwrap().unwrap();
        }
        assert_eq!(
            std::fs::read_to_string(&file).unwrap(),
            format!("{alias} {KEY1}\n")
        );
        let err = pin_host_key(&file, "bx_1", &alias, KEY2).unwrap_err();
        assert!(err.contains("refusing silent host-key swap"), "{err}");
        assert!(err.contains(&file.display().to_string()), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn validates_ssh_targets_against_scope() {
        assert!(validate_target_host("51.254.44.205", NetScope::PublicOnly).is_ok());
        assert!(validate_target_host("ssh.app.daytona.io", NetScope::PublicOnly).is_ok());
        for bad in [
            "127.0.0.1",
            "169.254.169.254",
            "168.63.129.16",
            "10.0.0.1",
            "192.168.1.5",
            "::1",
            "fe80::1",
            "localhost",
            "box.internal",
            "-oProxyCommand=id",
        ] {
            assert!(
                validate_target_host(bad, NetScope::PublicOnly).is_err(),
                "PublicOnly must reject {bad}"
            );
        }
        assert!(validate_target_host("127.0.0.1", NetScope::AllowPrivate).is_ok());
        assert!(validate_target_host("10.0.0.5", NetScope::AllowPrivate).is_ok());
        assert!(validate_target_host("169.254.169.254", NetScope::AllowPrivate).is_err());
        assert!(validate_target_host("168.63.129.16", NetScope::AllowPrivate).is_err());
    }

    #[tokio::test]
    async fn multi_address_ssh_probe_fails_over_to_reachable_address() {
        let live = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let live_addr = live.local_addr().unwrap();
        let closed_addr = {
            let probe = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            probe.local_addr().unwrap()
        };

        // Multi-address list with an unreachable first address fails over to the live one.
        let picked = pick_reachable_addr("ssh.example", &[closed_addr, live_addr])
            .await
            .unwrap();
        assert_eq!(picked, live_addr.ip());

        // When all candidate addresses refuse, probing returns an error naming the host.
        let err = pick_reachable_addr("ssh.example", &[closed_addr, closed_addr])
            .await
            .unwrap_err();
        assert!(err.contains("ssh.example"), "{err}");

        // End-to-end dual-stack `localhost` failover onto an IPv4-only listener.
        let got = verify_target_host("localhost", live_addr.port(), NetScope::AllowPrivate)
            .await
            .unwrap();
        assert_eq!(got, live_addr.ip());
    }
}
