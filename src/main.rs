mod sim;
use cells_core::{CellSpec, Host, plan};
use serde_json::{Value, json};
use std::{env, fs, io, process::ExitCode};

fn run() -> Result<Value, Value> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    if args.first().is_some_and(|arg| arg == "sim") {
        return sim::run(&args[1..]);
    }
    if args.is_empty() || args[0] == "--help" || args[0] == "help" {
        return Ok(
            json!({"usage":"cells-ctl demo | create | list | start ID | status ID | stats ID | exec ID 'command' | stop ID | delete ID | plan <cell.json|-> <fleet.json> | sim <db> ...","live_runtime":"Linux x86_64 pilot only"}),
        );
    }
    if args[0] != "plan" {
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        {
            let words = args
                .iter()
                .map(|s| {
                    s.to_str()
                        .ok_or_else(|| json!({"error":"invalid_argument"}))
                })
                .collect::<Result<Vec<_>, _>>()?;
            return cells_runtime::run(&words).map_err(|e| json!({"error":e.to_string()}));
        }
        #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
        return Err(json!({"error":"requires_linux_x86_64"}));
    }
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
        Ok(message) => {
            println!("{message}");
            ExitCode::SUCCESS
        }
        Err(message) => {
            eprintln!("{message}");
            ExitCode::from(2)
        }
    }
}
