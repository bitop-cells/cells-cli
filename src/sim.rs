use cells_controller::{Action, Error, Simulator};
use serde_json::{Value, json};
use std::{
    ffi::OsString,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

fn usage() -> Value {
    json!({"error":"usage","usage":"cells-ctl sim <db> init <fleet> | create <key> <cell|-> | get <id> | stop|start|delete <id> <generation> | capacity | offline|online <host>"})
}

fn error(e: Error) -> Value {
    json!({"error":e.to_string()})
}

pub fn run(args: &[OsString]) -> Result<Value, Value> {
    let [db, cmd, rest @ ..] = args else {
        return Err(usage());
    };
    let path = Path::new(db);
    let now = || {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64
    };
    let cmd = cmd.to_str().ok_or_else(usage)?;
    if cmd == "init" {
        let [file] = rest else { return Err(usage()) };
        Simulator::init(path, &super::read_fleet(file)?, now).map_err(error)?;
        return Ok(json!({"simulation":true,"initialized":true}));
    }
    let mut sim = Simulator::open(path, now).map_err(error)?;
    let cell = match (cmd, rest) {
        ("capacity", []) => {
            return Ok(json!({"simulation":true,"hosts":sim.capacity().map_err(error)?}));
        }
        ("online" | "offline", [id]) => {
            let host = id.to_str().ok_or_else(usage)?;
            sim.set_online(host, cmd == "online").map_err(error)?;
            return Ok(json!({"simulation":true,"host":host,"online":cmd=="online"}));
        }
        ("create", [key, file]) => {
            sim.create(key.to_str().ok_or_else(usage)?, super::read_cell(file)?)
        }
        ("get", [id]) => sim.get(id.to_str().ok_or_else(usage)?),
        ("start" | "stop" | "delete", [id, generation]) => {
            let action = match cmd {
                "start" => Action::Start,
                "stop" => Action::Stop,
                _ => Action::Delete,
            };
            let generation = generation
                .to_str()
                .and_then(|s| s.parse().ok())
                .ok_or_else(usage)?;
            sim.change(id.to_str().ok_or_else(usage)?, generation, action)
        }
        _ => return Err(usage()),
    }
    .map_err(error)?;
    Ok(json!({"simulation":true,"cell":cell}))
}
