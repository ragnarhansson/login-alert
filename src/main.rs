//! login-alert: watches the auth log for successful SSH logins and sends a
//! Pushover notification for each one.
//!
//! Configuration (environment variables):
//!   PUSHOVER_TOKEN  - Pushover application API token (required)
//!   PUSHOVER_USER   - Pushover user/group key (required)
//!   AUTH_LOG        - log file to watch (default: /var/log/auth.log)
//!   POLL_INTERVAL   - seconds between checks (default: 1)

use regex::Regex;
use std::env;
use std::fs::File;
use std::io::{BufRead, BufReader, Seek, SeekFrom};
use std::os::unix::fs::MetadataExt;
use std::process::exit;
use std::thread::sleep;
use std::time::Duration;

/// Matches e.g. `sshd[123]: Accepted publickey for alice from 10.0.0.5 port 5022 ssh2`
/// (newer OpenSSH logs as `sshd-session[123]`).
const LOGIN_PATTERN: &str =
    r"sshd(?:-session)?\[\d+\]: Accepted (?P<method>\S+) for (?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)";

const PUSHOVER_URL: &str = "https://api.pushover.net/1/messages.json";

struct Config {
    token: String,
    user: String,
    log_path: String,
    poll: Duration,
}

struct Login {
    user: String,
    ip: String,
    port: String,
    method: String,
}

fn load_config() -> Config {
    let required = |name: &str| {
        env::var(name).unwrap_or_else(|_| {
            eprintln!("error: environment variable {name} is not set");
            exit(1);
        })
    };
    Config {
        token: required("PUSHOVER_TOKEN"),
        user: required("PUSHOVER_USER"),
        log_path: env::var("AUTH_LOG").unwrap_or_else(|_| "/var/log/auth.log".into()),
        poll: Duration::from_secs(
            env::var("POLL_INTERVAL")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(1),
        ),
    }
}

fn parse_login(re: &Regex, line: &str) -> Option<Login> {
    let c = re.captures(line)?;
    Some(Login {
        method: c["method"].to_string(),
        user: c["user"].to_string(),
        ip: c["ip"].to_string(),
        port: c["port"].to_string(),
    })
}

fn hostname() -> String {
    std::fs::read_to_string("/etc/hostname")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "unknown-host".into())
}

fn send_pushover(cfg: &Config, title: &str, message: &str) -> Result<(), String> {
    // Retry a few times so a brief network blip doesn't drop an alert.
    let mut last_err = String::new();
    for attempt in 1..=3 {
        match ureq::post(PUSHOVER_URL)
            .timeout(Duration::from_secs(15))
            .send_form(&[
                ("token", cfg.token.as_str()),
                ("user", cfg.user.as_str()),
                ("title", title),
                ("message", message),
            ]) {
            Ok(_) => return Ok(()),
            Err(ureq::Error::Status(code, resp)) => {
                let body = resp.into_string().unwrap_or_default();
                // 4xx means bad token/user etc. — retrying won't help.
                if (400..500).contains(&code) {
                    return Err(format!("HTTP {code}: {body}"));
                }
                last_err = format!("HTTP {code}: {body}");
            }
            Err(e) => last_err = e.to_string(),
        }
        sleep(Duration::from_secs(2 * attempt));
    }
    Err(last_err)
}

/// Follows a log file like `tail -F`: starts at the end, and reopens the
/// file from the beginning when it is rotated (inode change) or truncated.
struct Follower {
    path: String,
    reader: Option<BufReader<File>>,
    inode: u64,
    pos: u64,
}

impl Follower {
    fn new(path: &str) -> Self {
        let mut f = Follower { path: path.into(), reader: None, inode: 0, pos: 0 };
        if let Err(e) = f.open(true) {
            eprintln!("warning: cannot open {path}: {e} (will keep retrying)");
        }
        f
    }

    fn open(&mut self, seek_end: bool) -> std::io::Result<()> {
        let mut file = File::open(&self.path)?;
        self.inode = file.metadata()?.ino();
        self.pos = if seek_end { file.seek(SeekFrom::End(0))? } else { 0 };
        self.reader = Some(BufReader::new(file));
        Ok(())
    }

    /// Returns all complete new lines since the last call.
    fn read_new_lines(&mut self) -> Vec<String> {
        let mut lines = Vec::new();

        if self.reader.is_none() {
            // File was missing; when it appears, read it from the start.
            if self.open(false).is_err() {
                return lines;
            }
        }

        self.drain(&mut lines);

        // Detect rotation or truncation.
        match std::fs::metadata(&self.path) {
            Ok(meta) if meta.ino() != self.inode => {
                // Rotated: we already drained the old file; switch to the new one.
                if self.open(false).is_ok() {
                    self.drain(&mut lines);
                }
            }
            Ok(meta) if meta.len() < self.pos => {
                // Truncated in place.
                if self.open(false).is_ok() {
                    self.drain(&mut lines);
                }
            }
            Ok(_) => {}
            Err(_) => {} // Temporarily missing during rotation; keep the old handle.
        }
        lines
    }

    fn drain(&mut self, out: &mut Vec<String>) {
        let Some(reader) = self.reader.as_mut() else { return };
        loop {
            let mut buf = String::new();
            match reader.read_line(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if !buf.ends_with('\n') {
                        // Partial line still being written: rewind and wait.
                        let _ = reader.seek_relative(-(n as i64));
                        break;
                    }
                    self.pos += n as u64;
                    out.push(buf.trim_end().to_string());
                }
                Err(e) => {
                    eprintln!("warning: read error: {e}");
                    break;
                }
            }
        }
    }
}

fn main() {
    let cfg = load_config();
    let re = Regex::new(LOGIN_PATTERN).expect("valid regex");
    let host = hostname();

    eprintln!("login-alert: watching {} for SSH logins", cfg.log_path);
    let mut follower = Follower::new(&cfg.log_path);

    loop {
        for line in follower.read_new_lines() {
            if let Some(login) = parse_login(&re, &line) {
                let title = format!("SSH login on {host}");
                let message = format!(
                    "User '{}' logged in from {} (port {}) using {}",
                    login.user, login.ip, login.port, login.method
                );
                eprintln!("{title}: {message}");
                if let Err(e) = send_pushover(&cfg, &title, &message) {
                    eprintln!("error: failed to send Pushover notification: {e}");
                }
            }
        }
        sleep(cfg.poll);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn re() -> Regex {
        Regex::new(LOGIN_PATTERN).unwrap()
    }

    #[test]
    fn parses_publickey_login() {
        let l = "2026-12-20T10:04:09.108350+02:00 ai sshd-session[59124]: Accepted publickey for rgr from 10.0.0.119 port 54102 ssh2: ECDSA SHA256:abc";
        let login = parse_login(&re(), l).unwrap();
        assert_eq!(login.user, "rgr");
        assert_eq!(login.ip, "10.0.0.119");
        assert_eq!(login.port, "54102");
        assert_eq!(login.method, "publickey");
    }

    #[test]
    fn parses_classic_sshd_password_login() {
        let l = "Dec 20 10:04:09 host sshd[1]: Accepted password for bob from 2001:db8::1 port 40000 ssh2";
        let login = parse_login(&re(), l).unwrap();
        assert_eq!(login.user, "bob");
        assert_eq!(login.ip, "2001:db8::1");
        assert_eq!(login.method, "password");
    }

    #[test]
    fn ignores_failed_and_other_lines() {
        let r = re();
        assert!(parse_login(&r, "sshd[1]: Failed password for root from 1.2.3.4 port 22 ssh2").is_none());
        assert!(parse_login(&r, "sshd-session[52214]: Connection closed by 45.79.181.104 port 3310 [preauth]").is_none());
    }
}
