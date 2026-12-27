//! login-alert: follows the systemd journal for ssh.service and sends a
//! Pushover notification for each successful SSH login.
//!
//! Configuration (environment variables):
//!   PUSHOVER_TOKEN  - Pushover application API token (required)
//!   PUSHOVER_USER   - Pushover user/group key (required)
//!
//! The user running this must be able to read the system journal (root, or a
//! member of the `adm` or `systemd-journal` group).

use regex::Regex;
use std::env;
use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio, exit};
use std::thread::sleep;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Matches e.g. `sshd[123]: Accepted publickey for alice from 10.0.0.5 port 5022 ssh2`
/// (newer OpenSSH logs as `sshd-session[123]`).
const LOGIN_PATTERN: &str =
    r"sshd(?:-session)?\[\d+\]: Accepted (?P<method>\S+) for (?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)";

const SSH_UNIT: &str = "ssh.service";

const PUSHOVER_URL: &str = "https://api.pushover.net/1/messages.json";

struct Config {
    token: String,
    user: String,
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

/// Runs `journalctl -u ssh.service -f` and calls `on_line` for each new line.
/// Shows entries from `since` (Unix seconds) onwards, or only new entries if
/// `None`. Returns when journalctl exits.
fn follow_journal(since: Option<u64>, mut on_line: impl FnMut(&str)) -> std::io::Result<()> {
    let mut cmd = Command::new("journalctl");
    cmd.args(["-u", SSH_UNIT, "-f", "-o", "short-iso", "--no-pager"]);
    match since {
        Some(t) => cmd.args(["-n", "all", &format!("--since=@{t}")]),
        None => cmd.args(["-n", "0"]),
    };
    let mut child = cmd.stdin(Stdio::null()).stdout(Stdio::piped()).spawn()?;

    let stdout = child.stdout.take().expect("stdout is piped");
    let mut result = Ok(());
    for line in BufReader::new(stdout).split(b'\n') {
        match line {
            Ok(bytes) => on_line(&String::from_utf8_lossy(&bytes)),
            Err(e) => {
                result = Err(e);
                let _ = child.kill();
                break;
            }
        }
    }
    let status = child.wait()?;
    result?;
    eprintln!("warning: journalctl exited ({status})");
    Ok(())
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn main() {
    let cfg = load_config();
    let re = Regex::new(LOGIN_PATTERN).expect("valid regex");
    let host = hostname();

    eprintln!("login-alert: watching the {SSH_UNIT} journal for SSH logins");

    let mut since = None;
    loop {
        let result = follow_journal(since, |line| {
            if let Some(login) = parse_login(&re, line) {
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
        });
        if let Err(e) = result {
            eprintln!("error: cannot follow journal: {e}");
        }
        // Restart journalctl, picking up anything logged during the pause.
        since = Some(unix_now());
        sleep(Duration::from_secs(5));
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
