//! Explicit v2 development operations. The CLI never interprets guest paths on the host.
use crate::fleet::call;
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, OpenOptions},
    io::{self, IsTerminal, Read, Write},
    os::unix::fs::OpenOptionsExt,
    path::PathBuf,
    process::Command,
    sync::mpsc,
    thread,
};
type Result<T> = std::result::Result<T, Value>;
const LIMIT: usize = 8 * 1024 * 1024;
fn err(e: impl ToString) -> Value {
    json!({"error":e.to_string()})
}
fn hash(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
fn reference(target: Option<&str>, id: &str) -> Result<String> {
    let meta = call(&["status", id], target)?;
    if meta["state"] != "running" {
        return Err(err("running guest required"));
    }
    let generation = meta["generation"]
        .as_u64()
        .ok_or_else(|| err("missing generation"))?;
    Ok(format!("{}@{generation}", id.split('@').next().unwrap()))
}
fn put(target: Option<&str>, id: &str, local: &str, name: &str) -> Result<Value> {
    let mut data = vec![];
    let file = fs::File::open(local).map_err(err)?;
    if !file.metadata().map_err(err)?.is_file() {
        return Err(err("regular file required"));
    }
    file.take((LIMIT + 1) as u64)
        .read_to_end(&mut data)
        .map_err(err)?;
    if data.len() > LIMIT {
        return Err(err("upload limit 8 MiB"));
    }
    let digest = hash(&data);
    let mut offset = 0;
    loop {
        let end = (offset + 49152).min(data.len());
        let response = call(
            &[
                "put",
                id,
                name,
                &offset.to_string(),
                &data.len().to_string(),
                &digest,
                &B64.encode(&data[offset..end]),
            ],
            target,
        )?;
        if response["offset"] != end || response["complete"] != (end == data.len()) {
            return Err(err("unconfirmed upload"));
        }
        if end == data.len() {
            break;
        }
        offset = end;
    }
    Ok(json!({"file":name,"bytes":data.len(),"sha256":digest}))
}
fn get(target: Option<&str>, id: &str, name: &str, local: Option<&str>) -> Result<Value> {
    let mut data = vec![];
    let mut expected = None;
    let mut digest = String::new();
    loop {
        let response = call(&["get", id, name, &data.len().to_string()], target)?;
        let size = response["size"]
            .as_u64()
            .filter(|n| *n <= LIMIT as u64)
            .ok_or_else(|| err("invalid download size"))? as usize;
        if let Some(previous) = expected {
            if previous != size {
                return Err(err("file changed"));
            }
        } else {
            expected = Some(size);
            digest = response["sha256"].as_str().unwrap_or("").to_owned();
        }
        let bytes = B64
            .decode(
                response["data"]
                    .as_str()
                    .ok_or_else(|| err("missing data"))?,
            )
            .map_err(err)?;
        if bytes.len() != (size - data.len()).min(49152) {
            return Err(err("incomplete download"));
        }
        data.extend_from_slice(&bytes);
        if data.len() == size {
            break;
        }
    }
    if hash(&data) != digest {
        return Err(err("download checksum mismatch"));
    }
    let path = match local {
        Some(p) => PathBuf::from(p),
        None => {
            let dir = PathBuf::from(std::env::var_os("HOME").ok_or_else(|| err("HOME required"))?)
                .join(".local/share/bitop-cells/artifacts");
            fs::create_dir_all(&dir).map_err(err)?;
            dir.join(&digest)
        }
    };
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .map_err(err)?;
    file.write_all(&data)
        .and_then(|_| file.sync_all())
        .map_err(err)?;
    Ok(json!({"file":name,"path":path,"bytes":data.len(),"sha256":digest,"source":id}))
}
struct Terminal(String);
impl Drop for Terminal {
    fn drop(&mut self) {
        let _ = Command::new("stty").arg(&self.0).status();
    }
}
fn stty(arg: &str) -> Result<String> {
    let output = Command::new("stty")
        .arg(arg)
        .stdin(std::process::Stdio::inherit())
        .output()
        .map_err(err)?;
    if !output.status.success() {
        return Err(err("stty failed"));
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}
fn terminal(target: Option<&str>, id: &str) -> Result<()> {
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        return Err(err("interactive terminal required"));
    }
    let size = stty("size")?;
    let mut dims = size.split_whitespace();
    let mut random = [0; 16];
    fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut random))
        .map_err(err)?;
    let key = format!("{:032x}", u128::from_be_bytes(random));
    let saved = Terminal(stty("-g")?);
    call(
        &[
            "tty",
            id,
            "open",
            &key,
            dims.next().unwrap_or("24"),
            dims.next().unwrap_or("80"),
        ],
        target,
    )?;
    eprintln!("Interactive guest PTY. Ctrl-] disconnects.");
    let run = (|| {
        if !Command::new("stty")
            .args(["raw", "-echo"])
            .status()
            .map_err(err)?
            .success()
        {
            return Err(err("cannot set terminal mode"));
        }
        let (tx, rx) = mpsc::sync_channel(8);
        thread::spawn(move || {
            let mut buf = [0; 1024];
            while let Ok(n) = io::stdin().read(&mut buf) {
                if n == 0 || tx.send(buf[..n].to_vec()).is_err() {
                    break;
                }
            }
        });
        let mut stdout = io::stdout().lock();
        loop {
            let data = match rx.try_recv() {
                Ok(v) => v,
                Err(mpsc::TryRecvError::Empty) => vec![],
                Err(_) => break,
            };
            if data.contains(&29) {
                break;
            }
            let r = call(&["tty", id, "io", &key, &B64.encode(data)], target)?;
            stdout
                .write_all(
                    &B64.decode(
                        r["data"]
                            .as_str()
                            .ok_or_else(|| err("invalid terminal data"))?,
                    )
                    .map_err(err)?,
                )
                .map_err(err)?;
            stdout.flush().map_err(err)?;
            if r["done"] == true {
                return Ok(true);
            }
        }
        Ok(false)
    })();
    drop(saved);
    if !matches!(run, Ok(true)) {
        let _ = call(&["tty", id, "close", &key], target);
    }
    run.map(|_| ())
}
fn image(name: &str) -> Result<String> {
    let snap = format!("img-{name}");
    if !cells_core::compute::label(name) || !cells_core::compute::label(&snap) {
        return Err(err("invalid image label"));
    }
    Ok(snap)
}
pub fn run(args: &[&str], target: Option<&str>) -> Result<Option<Value>> {
    let reply = match args {
        ["upload", id, file, name] => put(target, &reference(target, id)?, file, name)?,
        ["download", id, name, file] => get(target, &reference(target, id)?, name, Some(file))?,
        ["export", id, name] => get(target, &reference(target, id)?, name, None)?,
        ["terminal", id] => {
            terminal(target, &reference(target, id)?)?;
            return Ok(None);
        }
        ["image", "capture", id, name] => call(&["snapshot", id, &image(name)?], target)?,
        ["image", "delete", name] => call(&["snapshot", "delete", &image(name)?], target)?,
        ["image", "custom"] => {
            let mut items = call(&["snapshot", "list"], target)?;
            if let Some(items) = items.as_array_mut() {
                items.retain(|s| s["name"].as_str().is_some_and(|s| s.starts_with("img-")))
            }
            items
        }
        ["template", path, name] => {
            let data = fs::read(path).map_err(err)?;
            if data.len() > 4096 {
                return Err(err("template too large"));
            }
            let template: Value = serde_json::from_slice(&data).map_err(err)?;
            let obj = template
                .as_object()
                .ok_or_else(|| err("expected template object"))?;
            let owner = template["host"]
                .as_str()
                .ok_or_else(|| err("template host required"))?;
            if target.is_some_and(|h| h != owner) {
                return Err(err("template host mismatch"));
            }
            let img = image(
                template["image"]
                    .as_str()
                    .ok_or_else(|| err("missing image"))?,
            )?;
            let mut cmd = vec!["clone", &img, name];
            for (k, v) in obj {
                let flag = match k.as_str() {
                    "host" | "image" => continue,
                    "cpu" => "--cpu",
                    "memory" => "--memory",
                    "network" => "--network",
                    "ttl" => "--ttl",
                    _ => return Err(err("unknown template option")),
                };
                cmd.extend([
                    flag,
                    v.as_str()
                        .ok_or_else(|| err("template values must be strings"))?,
                ]);
            }
            call(&cmd, Some(owner))?
        }
        _ => return Err(err("invalid development command")),
    };
    Ok(Some(reply))
}
