#[cfg(feature = "management")]
mod bootstrap;
#[cfg(feature = "management")]
mod dev;
#[cfg(feature = "management")]
mod fleet;
#[cfg(feature = "management")]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod local;
#[cfg(feature = "management")]
mod preview;
#[cfg(feature = "management")]
mod remote;
#[cfg(feature = "management")]
mod sim;
use cells_core::{CellSpec, Host, plan};
use serde_json::{Value, json};
#[cfg(feature = "management")]
use std::io::IsTerminal;
use std::{env, fs, io, process::ExitCode};

// The guest build shares the production planner but has no host or transport code.
#[cfg(not(feature = "management"))]
fn run() -> Result<Option<Value>, Value> {
    let argv: Vec<_> = env::args_os().skip(1).collect();
    let args = match argv.split_first() {
        Some((flag, rest)) if flag == "--json" => rest,
        _ => &argv,
    };
    if args.first().is_some_and(|arg| arg == "plan") {
        return offline_plan(args).map(Some);
    }
    Err(json!({"error":"planner_only", "usage":"cells-ctl plan <cell.json|-> <fleet.json>"}))
}

#[cfg(feature = "management")]
fn run() -> Result<Option<Value>, Value> {
    let argv: Vec<_> = env::args_os().skip(1).collect();
    let mut args = argv.as_slice();
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    if let [cmd] = args {
        if cmd == "__pilot-v1" {
            return local::from_stdin().map(Some);
        }
        if cmd == "__pilot-shell-v1" {
            return local::shell().map(|_| None);
        }
    }
    let mut explicit = None;
    let mut json_only = false;
    while let Some(flag) = args.first() {
        if flag == "--host" {
            let host = args
                .get(1)
                .and_then(|s| s.to_str())
                .ok_or_else(|| json!({"error":"missing_host"}))?;
            explicit = Some(host.to_owned());
            args = &args[2..];
        } else if flag == "--json" {
            json_only = true;
            args = &args[1..];
        } else {
            break;
        }
    }
    if args.is_empty() || args[0] == "--help" || args[0] == "help" {
        return Ok(Some(
            json!({"usage":"cells-ctl [--host HOST] [--json] demo [--shell] | create | list | start ID | status ID | stats ID | exec ID 'command' | stop ID | delete ID","development":"terminal ID | upload ID LOCAL NAME | download ID NAME LOCAL | export ID NAME | image capture ID LABEL | image custom | --host OWNER image delete LABEL | template JSON NAME","managed":"overview | events [AFTER_SEQ] | operation HEX_ID | request HEX_ID OP ... | demo --image ubuntu [--shell] | shell ID | hosts | capacity | host inspect|drain|resume HOST | create NAME [OPTIONS] | run NAME [OPTIONS] | image list | snapshot ID NAME | snapshot list | --host HOST snapshot delete NAME | --host HOST clone SNAP NAME | fetch ID PORT | preview ID PORT | preview-app ID PORT | forward ID PORT COUNT","options":"--class nano|micro|small|medium|large --cpu N --memory 1Gi --disk 4Gi --ttl SECONDS --image busybox|ubuntu --network none|private|packages --region R --zone Z --pool P --arch A --trust T","offline":"cells-ctl plan <cell.json|-> <fleet.json> | sim <db> ... | init --output <dir> --domain <domain> --region <r> --pool <p> [--mode systemd|k8s] [--token-ttl <secs>] | join --server <url> --token <token> --region <r> --pool <p> [--output <dir>] [--dry-run]","default_host":"~/.config/bitop-cells/host"}),
        ));
    }
    if args[0] == "sim" || args[0] == "plan" || args[0] == "init" || args[0] == "join" {
        if explicit.is_some() {
            return Err(json!({"error":"offline_command_does_not_take_host"}));
        }
        if args[0] == "sim" {
            return sim::run(&args[1..]).map(Some);
        }
        if args[0] == "init" {
            return bootstrap::run_init(&args[1..]).map(Some);
        }
        if args[0] == "join" {
            return bootstrap::run_join(&args[1..]).map(Some);
        }
        return offline_plan(args).map(Some);
    }
    let words = args
        .iter()
        .map(|s| {
            s.to_str()
                .ok_or_else(|| json!({"error":"invalid_argument"}))
        })
        .collect::<Result<Vec<_>, _>>()?;
    if matches!(words[0], "preview-app" | "forward") {
        return match words.as_slice() {
            ["preview-app", id, port] if explicit.is_none() && !json_only => {
                preview::open_app(id, port).map(|()| None)
            }
            ["forward", id, port, count] if explicit.is_none() => {
                preview::forward(id, port, count, json_only).map(|()| None)
            }
            ["preview-app", ..] => Err(json!({"error":"usage: cells-ctl preview-app ID PORT"})),
            _ => Err(json!({"error":"usage: cells-ctl [--json] forward ID PORT COUNT (1-8)"})),
        };
    }
    if words[0] == "preview" {
        return match words.as_slice() {
            [_, id, port] if explicit.is_none() => preview::run(id, port, json_only).map(|()| None),
            _ => Err(json!({"error":"usage: cells-ctl [--json] preview ID PORT"})),
        };
    }
    let linked = fleet::linked()?;
    match words.as_slice() {
        [
            "upload" | "download" | "export" | "template" | "terminal",
            ..,
        ]
        | ["image", "capture" | "delete" | "custom", ..]
            if linked =>
        {
            if json_only && words[0] == "terminal" {
                return Err(json!({"error":"terminal is interactive"}));
            }
            return dev::run(&words, explicit.as_deref());
        }
        ["demo"] | ["demo", "--shell"] if linked => {
            return fleet::demo(explicit.as_deref(), "busybox", words.len() == 2, json_only);
        }
        ["create"] if linked => {
            let name = format!("cell-{}", std::process::id());
            return fleet::route(&["create", &name], explicit.as_deref());
        }
        ["demo", "--image", image] => {
            return fleet::demo(explicit.as_deref(), image, false, json_only);
        }
        ["demo", "--image", image, "--shell"] => {
            return fleet::demo(explicit.as_deref(), image, true, json_only);
        }
        ["shell", id] if id.starts_with("c-") && !json_only => {
            fleet::prompt(explicit.as_deref(), id)?;
            return Ok(None);
        }
        _ => {}
    }
    if let Some(result) = fleet::route(&words, explicit.as_deref())? {
        return Ok(Some(result));
    }
    if linked {
        return Err(
            json!({"error":"unsupported controller command or legacy ID; SSH fallback disabled"}),
        );
    }
    let host = match explicit {
        Some(host) => Some(host),
        None => remote::default_host()?,
    };
    if words == ["demo", "--shell"] {
        if json_only {
            return Err(json!({"error":"shell_is_interactive"}));
        }
        if let Some(host) = host {
            return remote::shell(&host).map(|_| None);
        }
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        return local::shell().map(|_| None);
        #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
        return Err(json!({"error":"configure_an_ssh_host"}));
    }
    if let Some(host) = host {
        let interactive_demo = words == ["demo"] && !json_only && io::stdout().is_terminal();
        if interactive_demo {
            eprintln!("Booting a Firecracker microVM on {host} …");
        }
        let result = remote::request(&host, &words)?;
        if interactive_demo {
            let output = result["guest"]["output"]
                .as_str()
                .ok_or_else(|| json!({"error":"invalid_demo_reply"}))?;
            if result["guest"]["exit_code"] != 0
                || result["restart_persisted"] != true
                || result["cleanup"]["state"] != "deleted"
                || result["cleanup"]["unit_removed"] != true
                || result["cleanup"]["disk_removed"] != true
            {
                return Err(json!({"error":"demo_incomplete"}));
            }
            let safe: String = output
                .chars()
                .filter(|c| !c.is_control() || matches!(c, '\n' | '\t'))
                .collect();
            println!(
                "Guest {}\n{safe}\nRestart: file persisted on /work\nCleanup: VM and disk removed",
                result["guest"]["id"].as_str().unwrap_or("unknown")
            );
            return Ok(None);
        }
        return Ok(Some(result));
    }
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    return local::request(&words).map(Some);
    #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
    Err(json!({"error":"configure_an_ssh_host","hint":"Use cells-ctl --host SSH_ALIAS demo"}))
}

fn offline_plan(args: &[std::ffi::OsString]) -> Result<Value, Value> {
    if args.len() != 3 {
        return Err(json!({"error":"usage", "usage":"cells-ctl plan <cell.json|-> <fleet.json>"}));
    }
    let cell = read_cell(&args[1])?;
    let hosts = read_fleet(&args[2])?;
    let plan =
        plan(&cell, &hosts).map_err(|reason| json!({"error":"invalid_input","reason":reason}))?;
    let status = if plan.proposed_host.is_some() {
        "placeable"
    } else {
        "unschedulable"
    };
    Ok(json!({"status":status, "plan":plan}))
}

fn read_cell(path: &std::ffi::OsStr) -> Result<CellSpec, Value> {
    let request = if path == "-" {
        io::read_to_string(io::stdin())
    } else {
        fs::read_to_string(path)
    }
    .map_err(|_| json!({"error":"cannot_read_cell"}))?;
    serde_json::from_str(&request)
        .map_err(|e| json!({"error":"invalid_cell_json","line":e.line(),"column":e.column()}))
}

fn read_fleet(path: &std::ffi::OsStr) -> Result<Vec<Host>, Value> {
    let inventory = fs::read_to_string(path).map_err(|_| json!({"error":"cannot_read_fleet"}))?;
    serde_json::from_str(&inventory)
        .map_err(|e| json!({"error":"invalid_fleet_json","line":e.line(),"column":e.column()}))
}

fn main() -> ExitCode {
    match run() {
        Ok(None) => ExitCode::SUCCESS,
        Ok(Some(message)) => {
            println!("{message}");
            ExitCode::SUCCESS
        }
        Err(message) => {
            eprintln!("{message}");
            ExitCode::from(2)
        }
    }
}
