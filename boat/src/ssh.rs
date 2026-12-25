//! How this computer reaches a host on Boat: OpenSSH, with a key of the adapter's own that
//! Boat lets into each host it reaches (`POST /sandboxes/{id}/sshkey`), to the address Boat
//! answers, the host's key pinned as Boat answers it. A channel is that `ssh` running the
//! runtime's command; a file is written by one, carrying its bytes on standard input.

use std::fs::OpenOptions;
use std::io::{ErrorKind, Write as _};
use std::net::{IpAddr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::time::Duration;

use base64::Engine as _;
use steery_sdk::start::{Command, Stdio};
use tokio::io::AsyncWriteExt as _;

use crate::api::Ssh;
use crate::image::quote;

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

/// The adapter's key pair, in its folder in the runtime's config folder.
#[derive(Debug, Clone)]
pub struct Keys {
    dir: PathBuf,
    private: PathBuf,
    /// The public key, in OpenSSH format, as Boat takes it.
    pub public: String,
}

impl Keys {
    /// The key pair in `dir`, made there with `ssh-keygen` where there is none.
    pub fn at(dir: &Path) -> Result<Self, String> {
        private_dir(dir)?;
        let private = dir.join("id_ed25519");
        let public = dir.join("id_ed25519.pub");
        if !private.exists() || !public.exists() {
            let _ = std::fs::remove_file(&private);
            let _ = std::fs::remove_file(&public);
            let made = Command::new("ssh-keygen")
                .args([
                    "-q",
                    "-t",
                    "ed25519",
                    "-N",
                    "",
                    "-C",
                    "steery-adapter-boat",
                    "-f",
                ])
                .arg(&private)
                .output()
                .map_err(|e| format!("ssh-keygen did not run: {e}"))?;
            if !made.status.success() {
                return Err(format!(
                    "ssh-keygen could not make the adapter's key: {}",
                    String::from_utf8_lossy(&made.stderr).trim()
                ));
            }
        }
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o600)).map_err(
                |e| format!("the adapter's private key was not kept private: {e}"),
            )?;
        }
        let public = std::fs::read_to_string(&public)
            .map_err(|e| {
                format!(
                    "the adapter's public key {} does not read: {e}",
                    public.display()
                )
            })?
            .trim()
            .to_owned();
        Ok(Self {
            dir: dir.to_owned(),
            private,
            public,
        })
    }

    /// Pins the host key Boat answered for host `id` on first connect (TOFU, refusing any
    /// silent host-key swap), in a file of that host's own, and answers the command that
    /// runs `command` in it over `ssh`.
    pub fn argv(&self, id: &str, reach: &Ssh, command: &[String]) -> Result<Vec<String>, String> {
        let ssh_user = validate_ssh_user(&reach.ssh_user)?;
        let (host, port) = address(reach)?;
        let host_key = validate_host_key(&reach.host_key)?;
        let known = self.dir.join("known_hosts");
        private_dir(&known)?;
        let file = known.join(file_name(id)?);
        let named = if port == 22 {
            host.clone()
        } else {
            format!("[{host}]:{port}")
        };
        pin_host_key(&file, id, &named, &host_key)?;
        let known_hosts_opt = known_hosts_option(&file)?;
        let mut argv: Vec<String> = vec!["ssh".into(), "-T".into(), "-i".into()];
        argv.push(self.private.display().to_string());
        for option in [
            "IdentitiesOnly=yes".to_owned(),
            "BatchMode=yes".to_owned(),
            "StrictHostKeyChecking=yes".to_owned(),
            "GlobalKnownHostsFile=/dev/null".to_owned(),
            known_hosts_opt,
            "ConnectTimeout=20".to_owned(),
            "LogLevel=ERROR".to_owned(),
        ] {
            argv.extend(["-o".to_owned(), option]);
        }
        argv.extend(["-p".to_owned(), port.to_string()]);
        argv.push("--".to_owned());
        argv.push(format!("{ssh_user}@{host}"));
        argv.push(
            command
                .iter()
                .map(|arg| quote(arg))
                .collect::<Vec<_>>()
                .join(" "),
        );
        Ok(argv)
    }
}

/// Validates an SSH username: `^[A-Za-z0-9._-]+$` with no leading `-`.
fn validate_ssh_user(user: &str) -> Result<&str, String> {
    if user.is_empty() || user.len() > 256 {
        return Err("Boat's SSH user is empty or too long".into());
    }
    if user.starts_with('-')
        || !user
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err("Boat's SSH user contains disallowed characters".into());
    }
    Ok(user)
}

/// Validates an SSH target host as either a non-unspecified IP literal or a strict DNS
/// hostname (no leading `-`, no whitespace, no control chars, no legacy numeric-IP tricks).
fn validate_ssh_host(host: &str) -> Result<&str, String> {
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
    let labels: Vec<&str> = host.split('.').collect();
    if labels.is_empty() {
        return Err(format!("invalid SSH host {host:?}"));
    }
    for label in &labels {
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
    }
    let last = labels[labels.len() - 1];
    if last.bytes().all(|b| b.is_ascii_digit())
        || last.starts_with("0x")
        || last.starts_with("0X")
    {
        return Err(format!("invalid SSH host {host:?}"));
    }
    Ok(host)
}

/// Validates a single-line `<key-type> <base64>` SSH public host key, blocking newline and
/// `@cert-authority` / `@revoked` injection into `known_hosts`.
fn validate_host_key(raw: &str) -> Result<String, String> {
    if raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err("Boat's SSH host key contains control characters or newlines".into());
    }
    let trimmed = raw.trim_matches(' ');
    if trimmed.is_empty() || trimmed.starts_with(['@', '#', '-']) {
        return Err("Boat's SSH host key is empty or starts with a disallowed marker".into());
    }
    let parts: Vec<&str> = trimmed.split(' ').filter(|part| !part.is_empty()).collect();
    if parts.len() != 2 {
        return Err("Boat's SSH host key must be `<key-type> <base64>`".into());
    }
    let (key_type, key_b64) = (parts[0], parts[1]);
    if !ALLOWED_KEY_TYPES.contains(&key_type) {
        return Err(format!("Boat's SSH host key type {key_type:?} is not allowed"));
    }
    if key_b64.is_empty()
        || !key_b64
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
    {
        return Err("Boat's SSH host key is not valid base64".into());
    }
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(key_b64)
        .map_err(|_| "Boat's SSH host key is not valid base64".to_owned())?;
    if decoded.is_empty() {
        return Err("Boat's SSH host key is empty".into());
    }
    Ok(format!("{key_type} {key_b64}"))
}

/// Pins `canonical_key` for host `id` on first connect (TOFU, mode 0600). Subsequent calls
/// refuse any silent host-key swap; if the same host resumes on a new forwarded endpoint
/// with the identical pinned key, the new endpoint mapping is appended.
fn pin_host_key(file: &Path, id: &str, named: &str, canonical_key: &str) -> Result<(), String> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let entry = format!("{named} {canonical_key}\n");
    match OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(file)
    {
        Ok(mut handle) => handle.write_all(entry.as_bytes()).map_err(|e| {
            format!(
                "the host key of {id} was not written to {}: {e}",
                file.display()
            )
        }),
        Err(err) if err.kind() == ErrorKind::AlreadyExists => {
            let existing = std::fs::read_to_string(file).map_err(|e| {
                format!(
                    "the pinned host key of {id} in {} does not read: {e}",
                    file.display()
                )
            })?;
            let mut pinned: Option<String> = None;
            let mut has_named = false;
            for line in existing.lines().filter(|line| !line.trim().is_empty()) {
                let Some((addr, rest)) = line.split_once(' ') else {
                    return Err(format!(
                        "the pinned host key file of {id} is malformed: refusing to overwrite"
                    ));
                };
                let existing_key = validate_host_key(rest).map_err(|_| {
                    format!("the pinned host key file of {id} is malformed: refusing to overwrite")
                })?;
                match &pinned {
                    None => pinned = Some(existing_key),
                    Some(first) if first != &existing_key => {
                        return Err(format!(
                            "the pinned host key file of {id} holds conflicting keys"
                        ));
                    }
                    Some(_) => {}
                }
                if addr == named {
                    has_named = true;
                }
            }
            let Some(pinned) = pinned else {
                return Err(format!(
                    "the pinned host key file of {id} is empty: refusing to overwrite"
                ));
            };
            if pinned != canonical_key {
                return Err(format!(
                    "host key for {id} changed from pinned key; refusing silent host-key swap"
                ));
            }
            {
                use std::os::unix::fs::PermissionsExt as _;
                let _ = std::fs::set_permissions(file, std::fs::Permissions::from_mode(0o600));
            }
            if has_named {
                return Ok(());
            }
            let mut handle = OpenOptions::new()
                .append(true)
                .mode(0o600)
                .open(file)
                .map_err(|e| {
                    format!(
                        "the host key of {id} could not be updated in {}: {e}",
                        file.display()
                    )
                })?;
            handle.write_all(entry.as_bytes()).map_err(|e| {
                format!(
                    "the host key of {id} could not be updated in {}: {e}",
                    file.display()
                )
            })
        }
        Err(err) => Err(format!(
            "the host key of {id} was not written to {}: {err}",
            file.display()
        )),
    }
}

fn known_hosts_option(path: &Path) -> Result<String, String> {
    let raw = path.display().to_string();
    if raw.contains(['"', '\n', '\r', '\0']) {
        return Err("known_hosts path contains disallowed characters".into());
    }
    if raw.chars().any(char::is_whitespace) {
        Ok(format!("UserKnownHostsFile=\"{raw}\""))
    } else {
        Ok(format!("UserKnownHostsFile={raw}"))
    }
}

/// The validated host and port to reach: the forwarded IPv4 endpoint where Boat names one,
/// else the machine's own address on port 22.
fn address(reach: &Ssh) -> Result<(String, u16), String> {
    if let Some(endpoint) = reach.ssh_endpoint.as_deref().filter(|e| !e.is_empty()) {
        let (host_part, port) = endpoint
            .rsplit_once(':')
            .ok_or_else(|| format!("Boat's SSH endpoint {endpoint} names no port"))?;
        let port: u16 = port
            .parse()
            .map_err(|_| format!("Boat's SSH endpoint {endpoint} names no port"))?;
        if port == 0 {
            return Err(format!("Boat's SSH endpoint {endpoint} names port 0"));
        }
        let host = if let Some(inner) = host_part
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
        {
            let ip: Ipv6Addr = inner
                .parse()
                .map_err(|_| format!("Boat's SSH endpoint {endpoint} has an invalid IPv6 host"))?;
            if ip.is_unspecified() {
                return Err(format!("Boat's SSH endpoint {endpoint} has an invalid IPv6 host"));
            }
            inner.to_owned()
        } else {
            validate_ssh_host(host_part)?.to_owned()
        };
        return Ok((host, port));
    }
    match reach.machine_ip.as_deref().filter(|ip| !ip.is_empty()) {
        Some(ip) => Ok((validate_ssh_host(ip)?.to_owned(), 22)),
        None => Err("Boat named no address for the host's SSH server: is it running?".to_owned()),
    }
}

/// A host id as a safe single file name: its letters, digits, `-` and `_`.
fn file_name(id: &str) -> Result<String, String> {
    let name: String = id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if name.is_empty() || name == "." || name == ".." {
        return Err("host id does not make a valid known_hosts file name".into());
    }
    Ok(name)
}

/// `dir`, made where missing, and kept to its owner (0700).
fn private_dir(dir: &Path) -> Result<(), String> {
    use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(|e| format!("{} was not made: {e}", dir.display()))?;
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("{} was not kept private: {e}", dir.display()))
}

/// The command that writes `length` bytes from its standard input to `path` with `mode`:
/// into a file beside it, which becomes `path` only once every byte is there, and is
/// removed otherwise.
pub fn writing(path: &str, length: usize, mode: u32) -> Vec<String> {
    let script = format!(
        r#"set -eu
p={path}
t="$p.steery-put.$$"
mkdir -p "$(dirname "$p")"
trap 'rm -f "$t"' EXIT
cat > "$t"
n=$(wc -c < "$t" | tr -d ' ')
if [ "$n" != {length} ]; then echo "steery-put: $n of {length} bytes arrived" >&2; exit 3; fi
chmod {mode:o} "$t"
mv -f "$t" "$p"
trap - EXIT
"#,
        path = quote(path),
    );
    vec!["sh".to_owned(), "-c".to_owned(), script]
}

/// Runs `argv` here with `input` on its standard input, and waits `within` for it to end:
/// its standard error's last line where it fails.
pub async fn run(argv: &[String], input: Vec<u8>, within: Duration) -> Result<(), String> {
    let (program, args) = argv.split_first().ok_or("no command")?;
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn_async()
        .map_err(|e| format!("{program} did not start: {e}"))?;
    let mut stdin = child.stdin.take().ok_or("no standard input")?;
    let ran = async {
        // A command that ends early closes its input: what it said is the answer.
        let _ = stdin.write_all(&input).await;
        drop(stdin);
        child.wait_with_output().await
    };
    let out = tokio::time::timeout(within, ran)
        .await
        .map_err(|_| format!("no end within {} s", within.as_secs()))?
        .map_err(|e| format!("{program} did not end: {e}"))?;
    if out.status.success() {
        return Ok(());
    }
    let said = String::from_utf8_lossy(&out.stderr);
    let last = said
        .lines()
        .rev()
        .find(|line| !line.trim().is_empty())
        .unwrap_or("");
    Err(match out.status.code() {
        Some(code) => format!("exit {code}: {}", last.trim()),
        None => format!("ended by a signal: {}", last.trim()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_KEY_1: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockHostKeyOneForTestingOnly1234";
    const TEST_KEY_2: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockHostKeyTwoForTestingOnly5678";

    fn reach(endpoint: Option<&str>, ip: Option<&str>) -> Ssh {
        Ssh {
            ssh_user: "user".into(),
            machine_ip: ip.map(str::to_owned),
            ssh_endpoint: endpoint.map(str::to_owned),
            host_key: TEST_KEY_1.into(),
        }
    }

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("steery-boat-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn reaches_the_forwarded_endpoint_where_boat_names_one_else_the_machine() {
        assert_eq!(
            address(&reach(Some("51.254.44.205:19036"), Some("2001:db8::24"))).unwrap(),
            ("51.254.44.205".into(), 19036)
        );
        assert_eq!(
            address(&reach(None, Some("2001:db8::24"))).unwrap(),
            ("2001:db8::24".into(), 22)
        );
        assert!(address(&reach(None, None)).is_err());
        assert!(address(&reach(Some("51.254.44.205"), None)).is_err());
    }

    /// The channel's `ssh` takes the adapter's key only, never asks anything, pins the host
    /// key on first connect (TOFU), refuses silent host-key swaps, and terminates options
    /// with `--` before `user@host`.
    #[test]
    fn a_channel_pins_the_host_key_boat_answered() {
        let dir = scratch("argv");
        let keys = Keys {
            dir: dir.clone(),
            private: dir.join("id_ed25519"),
            public: String::new(),
        };
        let command = [
            "/home/user/.local/bin/steery".to_owned(),
            "host".into(),
            "attach".into(),
            "it's".into(),
        ];
        let argv = keys
            .argv("bx_ab/1", &reach(Some("1.2.3.4:2200"), None), &command)
            .unwrap();
        let file = dir.join("known_hosts").join("bx_ab_1");
        assert_eq!(
            std::fs::read_to_string(&file).unwrap(),
            format!("[1.2.3.4]:2200 {TEST_KEY_1}\n")
        );
        assert!(
            argv.windows(2)
                .any(|w| w == ["-o", "StrictHostKeyChecking=yes"])
        );
        assert!(
            argv.windows(2)
                .any(|w| w[1] == format!("UserKnownHostsFile={}", file.display()))
        );
        assert!(argv.windows(2).any(|w| w == ["-p", "2200"]));
        assert_eq!(
            &argv[argv.len() - 3..],
            [
                "--",
                "user@1.2.3.4",
                r"/home/user/.local/bin/steery host attach 'it'\''s'"
            ]
        );
        // Same pinned key on a new resumed IP appends the mapping without losing the pin.
        keys.argv("bx_ab/1", &reach(None, Some("9.9.9.9")), &command)
            .unwrap();
        assert_eq!(
            std::fs::read_to_string(&file).unwrap(),
            format!("[1.2.3.4]:2200 {TEST_KEY_1}\n9.9.9.9 {TEST_KEY_1}\n")
        );
        // Silent host-key swap is refused and leaves the pinned file untouched.
        let swapped = Ssh {
            host_key: TEST_KEY_2.into(),
            ..reach(None, Some("9.9.9.9"))
        };
        assert!(keys.argv("bx_ab/1", &swapped, &command).is_err());
        assert_eq!(
            std::fs::read_to_string(&file).unwrap(),
            format!("[1.2.3.4]:2200 {TEST_KEY_1}\n9.9.9.9 {TEST_KEY_1}\n")
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn rejects_ssh_flag_and_known_hosts_injection() {
        let dir = scratch("inject");
        let keys = Keys {
            dir: dir.clone(),
            private: dir.join("id_ed25519"),
            public: String::new(),
        };
        let command = ["id".to_owned()];
        for bad_user in ["", "-oProxyCommand=id", "user@evil", "a b", "root\nid"] {
            let bad = Ssh {
                ssh_user: bad_user.into(),
                ..reach(Some("1.2.3.4:22"), None)
            };
            assert!(keys.argv("bx_1", &bad, &command).is_err(), "{bad_user:?}");
        }
        for bad_endpoint in [
            "-oProxyCommand=id:22",
            "1.2.3.4:0",
            "1.2.3.4:notaport",
            "bad host:22",
            "0.0.0.0:22",
        ] {
            let bad = reach(Some(bad_endpoint), None);
            assert!(keys.argv("bx_1", &bad, &command).is_err(), "{bad_endpoint:?}");
        }
        for bad_key in [
            format!("{TEST_KEY_1}\n@cert-authority * {TEST_KEY_2}"),
            format!("@cert-authority * {TEST_KEY_1}"),
            format!("{TEST_KEY_1} extra"),
            "ssh-ed25519 not!base64".into(),
            "unknown-type AAAA".into(),
        ] {
            let bad = Ssh {
                host_key: bad_key.clone(),
                ..reach(Some("1.2.3.4:22"), None)
            };
            assert!(keys.argv("bx_1", &bad, &command).is_err(), "{bad_key:?}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A put's bytes become the file whole, with its mode, or not at all.
    #[tokio::test]
    async fn a_write_lands_whole_or_leaves_nothing() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = scratch("put");
        let path = dir.join("deep/in it/steery");
        let at = path.to_str().unwrap();
        let bytes = b"#!/bin/sh\necho hi\n".to_vec();
        run(
            &writing(at, bytes.len(), 0o755),
            bytes.clone(),
            Duration::from_secs(10),
        )
        .await
        .unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o7777,
            0o755
        );
        // Short of what was promised: refused, the old file kept, no partial one left.
        let why = run(
            &writing(at, 100, 0o644),
            b"short".to_vec(),
            Duration::from_secs(10),
        )
        .await
        .unwrap_err();
        assert_eq!(why, "exit 3: steery-put: 5 of 100 bytes arrived");
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
        let left: Vec<_> = std::fs::read_dir(path.parent().unwrap())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(left, ["steery"]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn keys_are_made_once_and_kept_private() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = scratch("keys");
        let made = Keys::at(&dir).unwrap();
        assert!(made.public.starts_with("ssh-ed25519 "), "{}", made.public);
        assert_eq!(
            std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(Keys::at(&dir).unwrap().public, made.public);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
