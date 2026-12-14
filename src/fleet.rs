use crate::remote;
use serde_json::{Value, json};
use std::{env, fs, io, path::PathBuf};
type Result<T> = std::result::Result<T, Value>;

fn error(e: impl ToString) -> Value {
    json!({"error":e.to_string()})
}
fn directory() -> Result<PathBuf> {
    Ok(
        PathBuf::from(env::var_os("HOME").ok_or_else(|| error("HOME required"))?)
            .join(".config/bitop-cells"),
    )
}
fn config() -> Result<Vec<String>> {
    let file = directory()?.join("fleet");
    let body = match fs::read_to_string(file) {
        Ok(text) => text,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(vec![]),
        Err(e) => return Err(error(e)),
    };
    let mut hosts = Vec::new();
    for line in body.lines().map(str::trim).filter(|x| !x.is_empty()) {
        if hosts.len() >= 16
            || hosts.iter().any(|s| s == line)
            || line.len() > 63
            || !line
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            || line.starts_with('-')
            || line.ends_with('-')
        {
            return Err(error("invalid or duplicate fleet alias"));
        }
        hosts.push(line.to_string())
    }
    if hosts.is_empty() {
        return Err(error("empty fleet configuration"));
    }
    Ok(hosts)
}

pub fn linked() -> Result<bool> {
    directory()?
        .join("link/enabled")
        .try_exists()
        .map_err(error)
}

pub fn route(args: &[&str], explicit: Option<&str>) -> Result<Option<Value>> {
    route_mode(args, explicit, false)
}

/// Preview access must stay on the authenticated, journaled controller path
/// even if the link configuration changes while waiting for the browser.
pub(crate) fn preview_call(args: &[&str]) -> Result<Value> {
    route_mode(args, None, true)?.ok_or_else(|| error("controller required"))
}
fn route_mode(
    args: &[&str],
    explicit: Option<&str>,
    controller_only: bool,
) -> Result<Option<Value>> {
    let managed = matches!(
        args,
        [
            "overview"
                | "operation"
                | "events"
                | "request"
                | "hosts"
                | "capacity"
                | "run"
                | "snapshot"
                | "image"
                | "host"
                | "clone"
                | "fetch",
            ..
        ] | ["create", _, ..]
    ) || args.get(1).is_some_and(|id| id.starts_with("c-"));
    if !managed && args != ["list"] {
        return Ok(None);
    }
    let dir = directory()?;
    let config_dir = dir.join("link");
    let v2 = config_dir.join("v2").try_exists().map_err(error)?;
    if controller_only && !v2 {
        return Err(error("v2 controller required"));
    }
    if config_dir.join("enabled").try_exists().map_err(error)? {
        let mut conn = cells_core::link::connect(&config_dir)
            .map_err(|_| error("controller unavailable or identity check failed; no fallback"))?;
        let mut request = Vec::new();
        let mut token = String::new();
        if v2
            && !matches!(
                args,
                [
                    "hosts"
                        | "capacity"
                        | "list"
                        | "status"
                        | "stats"
                        | "image"
                        | "overview"
                        | "operation"
                        | "events"
                        | "request",
                    ..
                ] | ["host", "inspect", _]
                    | ["snapshot", "list"]
            )
        {
            use std::io::Read;
            let mut bytes = [0u8; 16];
            fs::File::open("/dev/urandom")
                .and_then(|mut f| f.read_exact(&mut bytes))
                .map_err(error)?;
            token = format!("{:032x}", u128::from_be_bytes(bytes));
            request.extend(["request", token.as_str()]);
        }
        request.extend_from_slice(args);
        let key = match args {
            ["request", key, ..] => *key,
            _ => token.as_str(),
        };
        let lost = |_: io::Error| json!({"error":"controller session lost; check list and events before retrying","request_id":key});
        cells_core::link::send(&mut conn, &(explicit, request)).map_err(lost)?;
        let reply: std::result::Result<Value, Value> =
            cells_core::link::read(&mut conn, cells_core::link::MAX_FRAME).map_err(lost)?;
        return reply.map(Some);
    }
    if controller_only {
        return Err(error("controller link disabled"));
    }
    let hosts = config()?;
    if hosts.is_empty() {
        if !managed {
            return Ok(None);
        }
        return Err(error(
            "configure ~/.config/bitop-cells/fleet with SSH aliases",
        ));
    }
    cells_controller::router::Router {
        dir: &dir,
        hosts: &hosts,
        send: &remote::agent,
        legacy: Some(&remote::request),
    }
    .execute(args, explicit)
    .map(Some)
}

pub(crate) fn call(args: &[&str], target: Option<&str>) -> Result<Value> {
    route(args, target)?.ok_or_else(|| error("managed request required"))
}

fn plain(text: &str) -> String {
    text.chars()
        .filter(|c| !c.is_control() || matches!(c, '\n' | '\t'))
        .collect()
}

pub fn prompt(target: Option<&str>, id: &str) -> Result<()> {
    use std::io::Write;
    let state = call(&["status", id], target)?;
    if state["state"] != "running" {
        return Err(error("Cell is not running"));
    }
    let mut out = io::stdout().lock();
    writeln!(
        out,
        "{} on {} · {}\nEach command starts in /work. Type exit to leave.",
        id, state["host"], state["image"]
    )
    .map_err(error)?;
    let mut lines = io::stdin().lines();
    loop {
        write!(out, "cell:/work$ ")
            .and_then(|_| out.flush())
            .map_err(error)?;
        let Some(line) = lines.next() else { break };
        let line = line.map_err(error)?;
        if line.trim() == "exit" {
            break;
        }
        if line.trim().is_empty() {
            continue;
        }
        if line.len() > 1024 || line.contains('\0') {
            writeln!(out, "Use at most 1024 bytes of text.").map_err(error)?;
            continue;
        }
        let reply = call(&["exec", id, &line], target)?;
        let output = plain(
            reply["output"]
                .as_str()
                .ok_or_else(|| error("invalid result"))?,
        );
        write!(out, "{output}").map_err(error)?;
        if !output.is_empty() && !output.ends_with('\n') {
            writeln!(out).map_err(error)?;
        }
        if reply["exit_code"] != 0 {
            writeln!(out, "[exit {}]", reply["exit_code"]).map_err(error)?;
        }
    }
    Ok(())
}

pub fn demo(
    target: Option<&str>,
    image: &str,
    shell: bool,
    json_only: bool,
) -> Result<Option<Value>> {
    use std::io::IsTerminal;
    if shell && json_only {
        return Err(error("shell is interactive"));
    }
    let human = shell || (!json_only && io::stdout().is_terminal());
    let name = format!("demo-{}", std::process::id());
    let cell = call(
        &[
            "create", &name, "--class", "micro", "--image", image, "--ttl", "900",
        ],
        target,
    )?;
    let id = cell["id"]
        .as_str()
        .ok_or_else(|| error("unknown creation outcome"))?;
    let host = cell["host"].as_str().ok_or_else(|| error("unknown host"))?;
    let result = (|| {
        if human {
            eprintln!("Booting {image} on {host} · {id}");
        }
        call(&["start", id], Some(host))?;
        if shell {
            eprintln!("Temporary demo: exit deletes this Cell.");
            prompt(Some(host), id)?;
            return Ok(None);
        }
        let guest = call(
            &[
                "exec",
                id,
                "set -e; if test -r /etc/os-release; then head -1 /etc/os-release; fi; uname -sr; head -1 /proc/meminfo; df -h /work; echo persisted > proof",
            ],
            Some(host),
        )?;
        if guest["exit_code"] != 0 {
            return Err(error("guest write failed"));
        }
        call(&["stop", id], Some(host))?;
        call(&["start", id], Some(host))?;
        let proof = call(&["exec", id, "cat proof"], Some(host))?;
        if proof["exit_code"] != 0 || proof["output"] != "persisted\n" {
            return Err(error("restart proof failed"));
        }
        Ok(Some(guest))
    })();
    let cleanup = call(&["delete", id], Some(host))
        .map_err(|e| json!({"error":"cleanup_unconfirmed","id":id,"host":host,"reason":e}))?;
    if cleanup["disk_removed"] != true || cleanup["unit_removed"] != true {
        return Err(error("cleanup incomplete"));
    }
    if human {
        if let Some(guest) = result? {
            println!(
                "{}\nRestart: file persisted on /work",
                plain(guest["output"].as_str().unwrap_or_default())
            );
        }
        println!("Deleted {id} (VM and disk removed).");
        Ok(None)
    } else {
        Ok(Some(
            json!({"host":host,"guest":result?,"restart_persisted":true,"cleanup":cleanup}),
        ))
    }
}
