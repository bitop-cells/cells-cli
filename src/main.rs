use cells_core::{CellSpec, Host, plan};
use serde_json::{Value, json};
use std::{env, fs, io, process::ExitCode};

fn run() -> Result<Value, Value> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    if args.len() != 3 || args[0] != "plan" {
        return Err(json!({"error":"usage", "usage":"cells plan <cell.json|-> <fleet.json>"}));
    }
    let request = if args[1] == "-" {
        io::read_to_string(io::stdin())
    } else {
        fs::read_to_string(&args[1])
    }
    .map_err(|_| json!({"error":"cannot_read_cell"}))?;
    let cell: CellSpec = serde_json::from_str(&request)
        .map_err(|e| json!({"error":"invalid_cell_json","line":e.line(),"column":e.column()}))?;
    let inventory =
        fs::read_to_string(&args[2]).map_err(|_| json!({"error":"cannot_read_fleet"}))?;
    let hosts: Vec<Host> = serde_json::from_str(&inventory)
        .map_err(|e| json!({"error":"invalid_fleet_json","line":e.line(),"column":e.column()}))?;
    let plan =
        plan(&cell, &hosts).map_err(|reason| json!({"error":"invalid_input","reason":reason}))?;
    let status = if plan.proposed_host.is_some() {
        "placeable"
    } else {
        "unschedulable"
    };
    Ok(json!({"status":status, "plan":plan}))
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
