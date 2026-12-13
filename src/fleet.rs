use crate::remote;
use cells_controller::fleet::{Controller, choose};
use cells_core::{Host, Isolation, compute::Launch};
use serde_json::{Value, json};
use std::{env, fs, io, path::PathBuf, thread};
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

fn fanout<'a>(hosts: &'a [String], args: &[&str]) -> Vec<(&'a str, Result<Value>)> {
    thread::scope(|scope| {
        let jobs: Vec<_> = hosts
            .iter()
            .map(|h| (h.as_str(), scope.spawn(move || remote::agent(h, args))))
            .collect();
        jobs.into_iter()
            .map(|(h, j)| (h, j.join().unwrap_or_else(|_| Err(error("worker failed")))))
            .collect()
    })
}
fn inspect(hosts: &[String]) -> Vec<Value> {
    fanout(hosts, &["inspect"])
        .into_iter()
        .map(|(alias, answer)| {
            answer.unwrap_or_else(|e| json!({"host":alias,"accepting":false,"error":e["error"]}))
        })
        .collect()
}
fn targets(views: &[Value]) -> Vec<Host> {
    views
        .iter()
        .filter_map(|v| {
            if !v["supports"].as_array()?.iter().any(|s| s == "microvm") {
                return None;
            }
            Some(Host {
                id: v["host"].as_str()?.into(),
                accepting: v["accepting"].as_bool()?,
                supports: vec![Isolation::Microvm],
                available: serde_json::from_value(v["available"].clone()).ok()?,
            })
        })
        .collect()
}
fn inventory(c: &mut Controller, host: &str, response: Value) -> Result<Vec<Value>> {
    let mut items = response
        .as_array()
        .ok_or_else(|| error("bad inventory"))?
        .clone();
    let mut records = Vec::new();
    for item in &mut items {
        let name = item["name"].as_str().ok_or_else(|| error("missing name"))?;
        let id = item["id"].as_str().ok_or_else(|| error("missing ID"))?;
        records.push((name.to_owned(), id.to_owned()));
        item["host"] = json!(host);
    }
    c.observe(host, &records).map_err(error)?;
    Ok(items)
}
fn require_alias(hosts: &[String], host: &str) -> Result<()> {
    if !hosts.iter().any(|h| h == host) {
        return Err(error("host not in fleet"));
    }
    Ok(())
}

pub fn route(args: &[&str], explicit: Option<&str>) -> Result<Option<Value>> {
    let managed = matches!(
        args,
        [
            "hosts" | "capacity" | "run" | "snapshot" | "image" | "host" | "clone" | "fetch",
            ..
        ] | ["create", _, ..]
    ) || args.get(1).is_some_and(|id| id.starts_with("c-"));
    if !managed && args != ["list"] {
        return Ok(None);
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
    if let Some(h) = explicit {
        require_alias(&hosts, h)?;
    }
    let selected = explicit.map_or_else(|| hosts.clone(), |h| vec![h.to_owned()]);
    let answer = match args {
        ["hosts"] | ["capacity"] => json!(inspect(&selected)),
        ["host", op @ ("inspect" | "drain" | "resume"), alias] if explicit.is_none() => {
            require_alias(&hosts, alias)?;
            remote::agent(alias, &[op])?
        }
        ["image", "list"] => remote::agent(&selected[0], args)?,
        ["snapshot", "list"] => {
            let mut result = vec![];
            for (host, reply) in fanout(&selected, args) {
                for mut item in reply?
                    .as_array()
                    .ok_or_else(|| error("invalid snapshots"))?
                    .clone()
                {
                    item["host"] = json!(host);
                    result.push(item);
                }
            }
            json!(result)
        }
        ["snapshot", "delete", _] => remote::agent(
            explicit.ok_or_else(|| error("pin snapshot owner with --host"))?,
            args,
        )?,
        ["list"] => {
            let mut c = Controller::open(&directory()?).map_err(error)?;
            let mut all = vec![];
            for (host, reply) in fanout(&selected, args) {
                let values = reply.map_err(
                    |e| json!({"error":"incomplete_inventory","host":host,"reason":e["error"]}),
                )?;
                all.extend(inventory(&mut c, host, values)?);
            }
            // Legacy single-slot demos use a separate directory.
            for h in &selected {
                let response = remote::request(h, &["list"])?;
                for mut item in response
                    .as_array()
                    .ok_or_else(|| error("bad pilot inventory"))?
                    .clone()
                {
                    item["host"] = json!(h);
                    all.push(item)
                }
            }
            json!(all)
        }
        ["create" | "run", _, ..] | ["clone", _, _] => {
            let mut c = Controller::open(&directory()?).map_err(error)?;
            let (name, spec) = if args[0] == "clone" {
                if explicit.is_none() {
                    return Err(error("pin snapshot owner with --host"));
                }
                (args[2], None)
            } else {
                (
                    args[1],
                    Some(Launch::parse(args[1], &args[2..]).map_err(error)?),
                )
            };
            if let Some(owner) = c.assigned(name).map_err(error)? {
                require_alias(&hosts, &owner)?;
                inventory(&mut c, &owner, remote::agent(&owner, &["list"])?)?;
                if c.assigned(name).map_err(error)?.is_some() {
                    return Err(error("name in use"));
                }
            }
            let views = inspect(&selected);
            let candidates = targets(&views);
            let destination = if let Some(spec) = spec {
                choose(&spec, &candidates)
                    .ok_or_else(|| json!({"error":"no_eligible_hosts","hosts":views}))?
            } else {
                &selected[0]
            };
            c.reserve(name, destination).map_err(error)?;
            let reply=remote::agent(destination,args).map_err(|e|json!({"host":destination,"error":e["error"],"hint":"Check cells-ctl list before retrying."}))?;
            let id = reply["id"]
                .as_str()
                .ok_or_else(|| error("unknown creation outcome"))?;
            c.confirm(name, destination, id).map_err(error)?;
            reply
        }
        [
            cmd
            @ ("exec" | "status" | "start" | "stop" | "stats" | "delete" | "fetch" | "snapshot"),
            id,
            ..,
        ] if id.starts_with("c-") => {
            let dir = directory()?;
            let known = Controller::open(&dir)
                .map_err(error)?
                .destination(id)
                .map_err(error)?;
            if let (Some(pin), Some(owner)) = (explicit, &known)
                && pin != owner
            {
                return Err(error("host mismatch"));
            }
            let target = explicit
                .or(known.as_deref())
                .ok_or_else(|| error("unknown ID; run cells-ctl list to refresh"))?;
            require_alias(&hosts, target)?;
            let reply = remote::agent(target, args)?;
            if *cmd == "delete" && reply["id"] == *id && reply["state"] == "deleted" {
                Controller::open(&dir)
                    .map_err(error)?
                    .deleted(id, target)
                    .map_err(error)?;
            }
            reply
        }
        _ => return Err(error("invalid fleet operation")),
    };
    Ok(Some(answer))
}

fn call(args: &[&str], target: Option<&str>) -> Result<Value> {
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
