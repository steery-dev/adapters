//! How this computer reaches a host on Boat: OpenSSH, with a key of the adapter's own that
//! Boat lets into each host it reaches (`POST /sandboxes/{id}/sshkey`), to the address Boat
//! answers, the host's key pinned on first connect (TOFU) under a collision-free
//! `HostKeyAlias`. A channel is that `ssh` running the runtime's command; a file is written
//! by one, carrying its bytes on standard input.

use std::net::{IpAddr, Ipv6Addr};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use steery_adapter_netguard::{NetScope, ssh};
use steery_sdk::start::{Command, Stdio};
use tokio::io::AsyncWriteExt as _;

use crate::api::Ssh;
use crate::image::quote;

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
        ssh::private_dir(dir)?;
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
        std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("the adapter's private key was not kept private: {e}"))?;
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

    /// Atomically pins the host key Boat answered for host `id` on first connect (TOFU,
    /// refusing any silent host-key swap) under a SHA-256 `HostKeyAlias`, isolates OpenSSH
    /// from `~/.ssh/config` (`-F /dev/null`), and answers the `ssh` command dialing
    /// `verified_ip` directly (or `address(reach, scope)` when `None`) with no DNS TOCTOU.
    pub fn argv(
        &self,
        id: &str,
        reach: &Ssh,
        scope: NetScope,
        verified_ip: Option<IpAddr>,
        command: &[String],
    ) -> Result<Vec<String>, String> {
        let ssh_user = ssh::validate_user(&reach.ssh_user, "Boat's SSH user")?;
        let (host, port) = address(reach, scope)?;
        let connect_host = match verified_ip {
            Some(ip) => {
                let ip_str = ip.to_string();
                ssh::validate_target_host(&ip_str, scope)?;
                ip_str
            }
            None => host,
        };
        let host_key = ssh::validate_host_key(&reach.host_key)?;
        let known = self.dir.join("known_hosts");
        ssh::private_dir(&known)?;
        let (pin_name, alias) = ssh::host_key_alias("steery-boat", id)?;
        let file = known.join(pin_name);
        ssh::pin_host_key(&file, id, &alias, &host_key)?;
        let identity_opt = ssh::path_option("IdentityFile", &self.private)?;
        let known_hosts_opt = ssh::path_option("UserKnownHostsFile", &file)?;
        let mut argv: Vec<String> = vec!["ssh".into(), "-F".into(), "/dev/null".into(), "-T".into()];
        for option in [
            identity_opt,
            "IdentitiesOnly=yes".to_owned(),
            "BatchMode=yes".to_owned(),
            "StrictHostKeyChecking=yes".to_owned(),
            "GlobalKnownHostsFile=/dev/null".to_owned(),
            format!("HostKeyAlias={alias}"),
            known_hosts_opt,
            "ConnectTimeout=20".to_owned(),
            "LogLevel=ERROR".to_owned(),
        ] {
            argv.extend(["-o".to_owned(), option]);
        }
        argv.extend(["-p".to_owned(), port.to_string()]);
        argv.push("--".to_owned());
        argv.push(format!("{ssh_user}@{connect_host}"));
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

/// Validates Boat's SSH target address against `scope` and verifies its DNS-resolved IPs,
/// returning a verified `IpAddr` to dial directly with no DNS-rebinding TOCTOU.
pub async fn verify_reach(reach: &Ssh, scope: NetScope) -> Result<IpAddr, String> {
    let (host, port) = address(reach, scope)?;
    ssh::verify_target_host(&host, port, scope).await
}

/// The validated host and port to reach: the forwarded IPv4 endpoint where Boat names one,
/// else the machine's own address on port 22.
pub fn address(reach: &Ssh, scope: NetScope) -> Result<(String, u16), String> {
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
            let _ip: Ipv6Addr = inner
                .parse()
                .map_err(|_| format!("Boat's SSH endpoint {endpoint} has an invalid IPv6 host"))?;
            ssh::validate_target_host(inner, scope)?.to_owned()
        } else {
            ssh::validate_target_host(host_part, scope)?.to_owned()
        };
        return Ok((host, port));
    }
    match reach.machine_ip.as_deref().filter(|ip| !ip.is_empty()) {
        Some(ip) => Ok((ssh::validate_target_host(ip, scope)?.to_owned(), 22)),
        None => Err("Boat named no address for the host's SSH server: is it running?".to_owned()),
    }
}

/// The command that writes `length` bytes from its standard input to `path` with `mode`:
/// into a file beside it, which becomes `path` only once every byte is there, and is
/// removed otherwise.
pub fn writing(path: &str, length: usize, mode: u32) -> Vec<String> {
    let mode = mode & 0o7777;
    let script = format!(
        r#"set -eu
p={path}
t="$p.steery-put.$$"
mkdir -p "$(dirname "$p")"
trap 'rm -f "$t"' EXIT
umask 077
rm -f "$t"
(set -C; cat > "$t")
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

    const TEST_KEY_1: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMsNpqIr3RU3sC+JBURm+b5x1L2k+zp0KbLhnmdAcikf";
    const TEST_KEY_2: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJ419sgD/KMhlOOqU3wiXmMqgyWyCF4S2nFD8h5WwGFt";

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
            address(
                &reach(Some("51.254.44.205:19036"), Some("2606:4700:4700::24")),
                NetScope::PublicOnly
            )
            .unwrap(),
            ("51.254.44.205".into(), 19036)
        );
        assert_eq!(
            address(&reach(None, Some("2606:4700:4700::24")), NetScope::PublicOnly).unwrap(),
            ("2606:4700:4700::24".into(), 22)
        );
        assert!(address(&reach(None, None), NetScope::PublicOnly).is_err());
        assert!(address(&reach(Some("51.254.44.205"), None), NetScope::PublicOnly).is_err());
        // Private, loopback, link-local, metadata, and documentation IPs are rejected under PublicOnly.
        for bad in ["127.0.0.1", "169.254.169.254", "10.0.0.1", "2001:db8::24"] {
            assert!(
                address(&reach(None, Some(bad)), NetScope::PublicOnly).is_err(),
                "must reject {bad}"
            );
        }
    }

    /// The channel's `ssh` ignores `~/.ssh/config` (`-F /dev/null`), takes the adapter's key
    /// only, pins the host key on first connect (TOFU) under a collision-free `HostKeyAlias`,
    /// refuses silent host-key swaps, and terminates options with `--` before `user@host`.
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
        let (pin_name, alias) = ssh::host_key_alias("steery-boat", "bx_ab/1").unwrap();
        let argv = keys
            .argv(
                "bx_ab/1",
                &reach(Some("1.2.3.4:2200"), None),
                NetScope::PublicOnly,
                Some("1.2.3.4".parse().unwrap()),
                &command,
            )
            .unwrap();
        let file = dir.join("known_hosts").join(&pin_name);
        let expected_pin = format!("{alias} {TEST_KEY_1}\n");
        assert_eq!(std::fs::read_to_string(&file).unwrap(), expected_pin);
        assert!(argv.windows(2).any(|w| w == ["-F", "/dev/null"]));
        assert!(
            argv.windows(2)
                .any(|w| w == ["-o", "StrictHostKeyChecking=yes"])
        );
        assert!(
            argv.windows(2)
                .any(|w| w == ["-o", &format!("HostKeyAlias={alias}")])
        );
        assert!(
            argv.windows(2)
                .any(|w| w == ["-o", &format!("UserKnownHostsFile=\"{}\"", file.display())])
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
        // Same pinned key (even with trailing comment) on a resumed IP succeeds without mutating the pin file.
        let resumed = Ssh {
            host_key: format!("{TEST_KEY_1} root@sandbox"),
            ..reach(None, Some("9.9.9.9"))
        };
        keys.argv(
            "bx_ab/1",
            &resumed,
            NetScope::PublicOnly,
            Some("9.9.9.9".parse().unwrap()),
            &command,
        )
        .unwrap();
        assert_eq!(std::fs::read_to_string(&file).unwrap(), expected_pin);
        // Silent host-key swap is refused and leaves the pinned file untouched.
        let swapped = Ssh {
            host_key: TEST_KEY_2.into(),
            ..reach(None, Some("9.9.9.9"))
        };
        assert!(
            keys.argv("bx_ab/1", &swapped, NetScope::PublicOnly, None, &command)
                .is_err()
        );
        assert_eq!(std::fs::read_to_string(&file).unwrap(), expected_pin);
        ssh::remove_pin(&dir, "bx_ab/1");
        assert!(!file.exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn rejects_ssh_flag_known_hosts_and_ssrf_injection() {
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
            assert!(
                keys.argv("bx_1", &bad, NetScope::PublicOnly, None, &command)
                    .is_err(),
                "{bad_user:?}"
            );
        }
        for bad_endpoint in [
            "-oProxyCommand=id:22",
            "1.2.3.4:0",
            "1.2.3.4:notaport",
            "bad host:22",
            "0.0.0.0:22",
            "127.0.0.1:22",
            "169.254.169.254:22",
            "10.0.0.1:22",
        ] {
            let bad = reach(Some(bad_endpoint), None);
            assert!(
                keys.argv("bx_1", &bad, NetScope::PublicOnly, None, &command)
                    .is_err(),
                "{bad_endpoint:?}"
            );
        }
        for bad_key in [
            "ssh-ed25519 QUJD".into(),
            format!("{TEST_KEY_1}\n@cert-authority * {TEST_KEY_2}"),
            format!("@cert-authority * {TEST_KEY_1}"),
            "ssh-ed25519 not!base64".into(),
            "unknown-type AAAA".into(),
        ] {
            let bad = Ssh {
                host_key: bad_key.clone(),
                ..reach(Some("1.2.3.4:22"), None)
            };
            assert!(
                keys.argv("bx_1", &bad, NetScope::PublicOnly, None, &command)
                    .is_err(),
                "{bad_key:?}"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A put's bytes become the file whole, with its mode, or not at all.
    #[tokio::test]
    async fn a_write_lands_whole_or_leaves_nothing() {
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

    /// The staging temp file is created 0600 under `umask 077` before `chmod` runs, so a
    /// `0600` upload is never briefly world- or group-readable even under a `0022` umask.
    #[tokio::test]
    async fn writing_creates_temp_file_private_before_chmod() {
        let dir = scratch("umask");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("secret.key");
        let at = path.to_str().unwrap();
        let argv = writing(at, 6, 0o600);
        let (program, args) = argv.split_first().unwrap();
        let mut child = Command::new(program)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn_async()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        stdin.write_all(b"sec").await.unwrap();
        stdin.flush().await.unwrap();

        let temp = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Ok(entries) = std::fs::read_dir(&dir) {
                    for entry in entries.flatten() {
                        let name = entry.file_name();
                        if name.to_string_lossy().starts_with("secret.key.steery-put.") {
                            return entry.path();
                        }
                    }
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("staging temp file never appeared");
        let temp_mode = std::fs::metadata(&temp).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            temp_mode, 0o600,
            "staging temp file must be 0600 before chmod, got {temp_mode:04o}"
        );

        stdin.write_all(b"ret").await.unwrap();
        drop(stdin);
        let out = child.wait_with_output().await.unwrap();
        assert!(
            out.status.success(),
            "writing failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(std::fs::read(&path).unwrap(), b"secret");
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
