//! One authenticated OpenSSH hop. The remote shell sees a fixed entry point;
//! guest commands and all other argument data travel only on stdin.
use serde_json::{Value, json};
use std::{
    env, fs,
    io::{self, Write},
    path::PathBuf,
    process::{Command, Stdio},
};

pub fn default_host() -> Result<Option<String>, Value> {
    let Some(home) = env::var_os("HOME") else {
        return Ok(None);
    };
    let path = PathBuf::from(home).join(".config/bitop-cells/host");
    match fs::read_to_string(path) {
        Ok(s) => Ok(Some(s.trim().to_owned())),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(json!({"error":"cannot_read_host_config"})),
    }
}

fn ssh(host: &str) -> Result<Command, Value> {
    if host.len() > 253
        || !host.starts_with(|c: char| c.is_ascii_alphanumeric())
        || !host
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
    {
        return Err(json!({"error":"invalid_ssh_alias"}));
    }
    let mut ssh = Command::new("/usr/bin/ssh");
    ssh.args([
        "-T",
        "-a",
        "-x",
        "-oBatchMode=yes",
        "-oStrictHostKeyChecking=yes",
        "-oClearAllForwardings=yes",
        "-oConnectTimeout=7",
        "-oServerAliveInterval=10",
        "-oServerAliveCountMax=3",
        "--",
        host,
    ]);
    Ok(ssh)
}

fn transport_error(host: &str) -> Value {
    json!({"error":"ssh_session_failed","host":host,"hint":"Check cells-ctl list before retrying; the remote outcome may be unknown."})
}

pub fn request(host: &str, args: &[&str]) -> Result<Value, Value> {
    send(host, args, false)
}
pub fn agent(host: &str, args: &[&str]) -> Result<Value, Value> {
    send(host, args, true)
}
fn send(host: &str, args: &[&str], agent: bool) -> Result<Value, Value> {
    let body = serde_json::to_vec(args).map_err(|_| json!({"error":"invalid_request"}))?;
    if body.len() > 8192 {
        return Err(json!({"error":"request_too_large"}));
    }
    let mut child = ssh(host)?
        .arg(if agent {
            r#"exec "$HOME/.local/bin/cells-agent" call"#
        } else {
            r#"exec "$HOME/.local/bin/cells-ctl" __pilot-v1"#
        })
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|_| transport_error(host))?;
    let sent = child.stdin.take().expect("piped stdin").write_all(&body);
    let output = child
        .wait_with_output()
        .map_err(|_| transport_error(host))?;
    if sent.is_err() || output.status.code() == Some(255) {
        return Err(transport_error(host));
    }
    if !output.status.success() {
        let message = output.stderr.split(|b| *b == b'\n').rev().find_map(|line| {
            serde_json::from_slice::<Value>(line)
                .ok()
                .filter(|v| v["error"].is_string())
        });
        return Err(message.unwrap_or_else(|| transport_error(host)));
    }
    let mut response: Value =
        serde_json::from_slice(&output.stdout).map_err(|_| transport_error(host))?;
    if let Some(obj) = response.as_object_mut() {
        obj.insert("host".into(), json!(host));
    }
    Ok(response)
}

pub fn shell(host: &str) -> Result<(), Value> {
    let mut command = ssh(host)?;
    eprintln!("Connecting to {host} …");
    let status = command
        .arg(r#"exec "$HOME/.local/bin/cells-ctl" __pilot-shell-v1"#)
        .status()
        .map_err(|_| transport_error(host))?;
    if status.success() {
        Ok(())
    } else {
        Err(transport_error(host))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_an_ssh_alias() {
        for bad in [
            "",
            "-F",
            "-oProxyCommand=bad",
            "host;cmd",
            "a b",
            "host\n",
            "user@host",
            "~/file",
        ] {
            assert!(ssh(bad).is_err());
        }
        assert!(ssh("pilot-01.local").is_ok());
    }
}
