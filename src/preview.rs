//! One private, generation-fenced GET, rendered as inert text on loopback.
use serde_json::{Value, json};
use std::{
    fs::File,
    io::{self, Read, Write},
    net::{Ipv4Addr, TcpListener, TcpStream},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

type Result<T> = std::result::Result<T, Value>;
fn error(message: &str) -> Value {
    json!({"error":message})
}
fn local(_: io::Error) -> Value {
    error("local preview unavailable")
}
fn epoch() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(u64::MAX, |t| t.as_secs())
}
const EXPIRED: &str = "preview expired or Cell no longer available";
const DENIED: &str = "HTTP/1.1 403 Forbidden\r\nCache-Control: no-store\r\nConnection: close\r\nContent-Type: text/plain; charset=utf-8\r\nReferrer-Policy: no-referrer\r\nContent-Length: 63\r\n\r\nPreview unavailable. For a fresh link, rerun cells-ctl preview.";

// A laptop can suspend the monotonic clock. A wall-clock adjustment
// must not lengthen the original budget either.
#[derive(Clone, Copy)]
struct Deadline {
    mono: Instant,
    wall: SystemTime,
}
impl Deadline {
    fn new(duration: Duration) -> Self {
        Self {
            mono: Instant::now() + duration,
            wall: SystemTime::now() + duration,
        }
    }
    fn left(self) -> Duration {
        self.mono.saturating_duration_since(Instant::now()).min(
            self.wall
                .duration_since(SystemTime::now())
                .unwrap_or_default(),
        )
    }
    fn expired(self) -> bool {
        self.left().is_zero()
    }
}

#[derive(PartialEq, Debug)]
struct Target {
    id: String,
    reference: String,
    expires: u64,
    port: u16,
}
impl Target {
    fn read(id: &str, port: u16, meta: &Value) -> Result<Self> {
        let generation = meta["generation"].as_u64().unwrap_or_default();
        let expires = meta["expires_at"].as_u64().unwrap_or_default();
        if generation == 0
            || expires <= epoch()
            || meta["id"] != id
            || meta["state"] != "running"
            || meta["network"] != "private"
        {
            return Err(error(EXPIRED));
        }
        Ok(Self {
            id: id.into(),
            reference: format!("{id}@{generation}"),
            expires,
            port,
        })
    }
    fn fetch(
        &self,
        mut call: impl FnMut(&[&str]) -> Result<Value>,
        until: Deadline,
    ) -> Result<String> {
        let current = |meta: Value| {
            if until.expired() || *self != Self::read(&self.id, self.port, &meta)? {
                return Err(error(EXPIRED));
            }
            Ok(())
        };
        if until.expired() {
            return Err(error(EXPIRED));
        }
        current(call(&["status", &self.reference])?)?;
        let response = call(&["fetch", &self.reference, &self.port.to_string()])?;
        let body = response["body"]
            .as_str()
            .filter(|b| b.len() <= 65_536 && response["id"] == self.id)
            .ok_or_else(|| error("preview response refused"))?;
        if until.expired() {
            return Err(error(EXPIRED));
        }
        current(call(&["status", &self.reference])?)?;
        Ok(body.to_owned())
    }
}

fn authorized(request: &str, host: &str, token: &str) -> bool {
    let Some(head) = request.strip_suffix("\r\n\r\n") else {
        return false;
    };
    let mut lines = head.split("\r\n");
    if !head.is_ascii() || lines.next() != Some(format!("GET /{token} HTTP/1.1").as_str()) {
        return false;
    }
    let mut seen = false;
    for line in lines {
        let Some((key, value)) = line.split_once(':') else {
            return false;
        };
        if key.is_empty()
            || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            || value.bytes().any(|b| b.is_ascii_control())
        {
            return false;
        }
        match key.to_ascii_lowercase().as_str() {
            "host" if !seen && value.trim() == host => seen = true,
            "sec-fetch-user" if value.trim() == "?1" => {}
            "sec-fetch-dest" if value.trim() == "document" => {}
            "sec-fetch-site" if value.trim() == "none" => {}
            "sec-fetch-mode" if value.trim() == "navigate" => {}
            "accept"
            | "accept-language"
            | "user-agent"
            | "accept-encoding"
            | "connection"
            | "cache-control"
            | "pragma"
            | "priority"
            | "upgrade-insecure-requests"
            | "dnt"
            | "sec-gpc" => {}
            k if k.starts_with("sec-ch-") => {}
            _ => return false,
        }
    }
    seen
}
fn request(s: &mut TcpStream, host: &str, token: &str, until: Deadline) -> io::Result<bool> {
    let until = Deadline::new(until.left().min(Duration::from_millis(750)));
    let mut data = [0u8; 8192];
    let mut used = 0;
    while used < data.len() && !until.expired() {
        s.set_read_timeout(Some(until.left()))?;
        let n = s.read(&mut data[used..])?;
        if n == 0 {
            break;
        }
        used += n;
        if data[..used].windows(4).any(|w| w == b"\r\n\r\n") {
            return Ok(std::str::from_utf8(&data[..used]).is_ok_and(|r| authorized(r, host, token)));
        }
    }
    Ok(false)
}
fn serve(
    listener: TcpListener,
    token: &str,
    until: Deadline,
    fetch: impl FnOnce() -> Result<String>,
) -> Result<()> {
    let host = listener.local_addr().map_err(local)?.to_string();
    listener.set_nonblocking(true).map_err(local)?;
    let mut remaining = 24;
    while !until.expired() && remaining > 0 {
        let (mut stream, peer) = match listener.accept() {
            Ok(pair) => pair,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(25));
                continue;
            }
            Err(e) => return Err(local(e)),
        };
        remaining -= 1;
        stream.set_nonblocking(false).map_err(local)?;
        stream
            .set_write_timeout(Some(Duration::from_secs(1)))
            .map_err(local)?;
        if peer.ip() != Ipv4Addr::LOCALHOST
            || !request(&mut stream, &host, token, until).unwrap_or(false)
            || until.expired()
        {
            let _ = stream.write_all(DENIED.as_bytes());
            continue;
        }
        drop(listener);
        // A slow controller cannot keep the browser connection or preview alive.
        let body = match fetch() {
            Ok(body) if !until.expired() => body,
            outcome => {
                let _ = stream.write_all(DENIED.as_bytes());
                return Err(outcome.err().unwrap_or_else(|| error(EXPIRED)));
            }
        };
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nContent-Security-Policy: sandbox; default-src 'none'; frame-ancestors 'none'; base-uri 'none'\r\n\r\n{}",
            body.len(),
            body
        );
        let mut data = response.as_bytes();
        while !data.is_empty() {
            let left = until.left();
            if left.is_zero() {
                return Err(error(EXPIRED));
            }
            stream
                .set_write_timeout(Some(left.min(Duration::from_secs(1))))
                .map_err(local)?;
            let sent = stream.write(data).map_err(local)?;
            if sent == 0 {
                return Err(error("preview disconnected"));
            }
            data = &data[sent..];
        }
        return Ok(());
    }
    Err(error(EXPIRED))
}
pub fn run(id: &str, port: &str, json_only: bool) -> Result<()> {
    let bad = || error("expected a full Cell ID and port 1024-65535");
    if !id.strip_prefix("c-").is_some_and(|s| {
        s.len() == 32
            && s.bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    }) {
        return Err(bad());
    }
    let port = port
        .parse::<u16>()
        .ok()
        .filter(|p| *p >= 1024)
        .ok_or_else(bad)?;
    let target = Target::read(id, port, &crate::fleet::preview_call(&["status", id])?)?;
    let timeout = target.expires.saturating_sub(epoch()).min(60);
    if timeout < 2 {
        return Err(error(EXPIRED));
    }
    let until = Deadline::new(Duration::from_secs(timeout));
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(local)?;
    let mut bytes = [0; 16];
    File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut bytes))
        .map_err(local)?;
    let token = format!("{:032x}", u128::from_be_bytes(bytes));
    let url = format!("http://{}/{token}", listener.local_addr().map_err(local)?);
    if json_only {
        println!(
            "{}",
            json!({"url":url,"cell":target.reference,"port":port,"seconds":timeout})
        );
    } else {
        println!("Open once in a private window within {timeout}s. Keep this link private.\n{url}");
    }
    io::stdout().flush().map_err(local)?;
    serve(listener, &token, until, move || {
        bounded(until, move || {
            target.fetch(crate::fleet::preview_call, until)
        })
    })
}

fn bounded(
    until: Deadline,
    fetch: impl FnOnce() -> Result<String> + Send + 'static,
) -> Result<String> {
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    thread::spawn(move || {
        if !until.expired() {
            let _ = tx.send(fetch());
        }
    });
    loop {
        if until.expired() {
            return Err(error(EXPIRED));
        }
        match rx.recv_timeout(until.left().min(Duration::from_millis(250))) {
            Ok(result) if !until.expired() => return result,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
            _ => return Err(error(EXPIRED)),
        }
    }
}

#[cfg(test)]
mod tests;
