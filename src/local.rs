//! Linux pilot entry points. Internal SSH requests never recurse into routing,
//! read arbitrary host paths or invoke controller/simulator commands.
use serde_json::{Value, json};
use std::io::{self, Read, Write};

pub fn request(args: &[&str]) -> Result<Value, Value> {
    cells_runtime::run(args).map_err(|e| json!({"error":e.to_string()}))
}

pub fn from_stdin() -> Result<Value, Value> {
    let mut bytes = Vec::new();
    io::stdin()
        .take(8193)
        .read_to_end(&mut bytes)
        .map_err(|_| json!({"error":"read_request"}))?;
    if bytes.len() > 8192 {
        return Err(json!({"error":"request_too_large"}));
    }
    let args: Vec<String> =
        serde_json::from_slice(&bytes).map_err(|_| json!({"error":"bad_request"}))?;
    let words: Vec<_> = args.iter().map(String::as_str).collect();
    request(&words)
}

fn prompt(id: &str) -> Result<(), Value> {
    let disconnected = |_: io::Error| json!({"error":"session_disconnected"});
    let mut out = io::stdout().lock();
    writeln!(out,"Linux microVM {id}\n1 vCPU · 512 MiB RAM · 256 MiB /work · offline\nOne command per line. Only files in /work persist between commands.\nType exit to delete this Cell.").map_err(disconnected)?;
    let mut input = io::stdin().lines();
    loop {
        write!(out, "cell:/work$ ")
            .and_then(|_| out.flush())
            .map_err(disconnected)?;
        let Some(line) = input.next() else { break };
        let line = line.map_err(disconnected)?;
        if line.trim() == "exit" {
            break;
        }
        if line.trim().is_empty() {
            continue;
        }
        if line.len() > 1024 || line.contains('\0') {
            writeln!(out, "Use at most 1024 bytes of text.").map_err(disconnected)?;
            continue;
        }
        let result = request(&["exec", id, &line])?;
        let output = result["output"]
            .as_str()
            .ok_or_else(|| json!({"error":"invalid_guest_reply"}))?;
        let safe: String = output
            .chars()
            .filter(|c| !c.is_control() || matches!(c, '\n' | '\t'))
            .collect();
        write!(out, "{safe}").map_err(disconnected)?;
        if !safe.is_empty() && !safe.ends_with('\n') {
            writeln!(out).map_err(disconnected)?;
        }
        if result["exit_code"] != 0 {
            writeln!(out, "[exit {}]", result["exit_code"]).map_err(disconnected)?;
        }
    }
    Ok(())
}

pub fn shell() -> Result<(), Value> {
    let created = request(&["create"])?;
    let id = created["id"]
        .as_str()
        .ok_or_else(|| json!({"error":"missing_cell_id"}))?;
    let session = request(&["start", id]).and_then(|_| prompt(id));
    // Never clean up a replacement Cell. The runtime checks the full ID again.
    request(&["delete", id]).map_err(|_| json!({"error":"cleanup_unconfirmed","id":id}))?;
    session?;
    println!("Deleted {id} (VM and disk removed).");
    Ok(())
}
