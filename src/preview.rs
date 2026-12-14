//! Private, generation-fenced operator requests. No client headers reach a guest.
mod app;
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
const DENIED: &str = "HTTP/1.1 403 Forbidden\r\nCache-Control: no-store\r\nConnection: close\r\nContent-Type: text/plain; charset=utf-8\r\nReferrer-Policy: no-referrer\r\nContent-Length: 61\r\n\r\nRequest refused. Check local access or run the command again.";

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

#[derive(Clone, PartialEq, Debug)]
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

#[derive(Clone, Copy)]
enum Auth<'a> {
    Link(&'a str),
    Bearer(&'a str),
}

fn authorized(request: &str, host: &str, auth: Auth<'_>) -> bool {
    let Some(head) = request.strip_suffix("\r\n\r\n") else {
        return false;
    };
    let mut lines = head.split("\r\n");
    let token = match auth {
        Auth::Link(token) => token,
        Auth::Bearer(_) => "",
    };
    let mut authenticated = matches!(auth, Auth::Link(_));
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
            "authorization" if !authenticated => {
                let Auth::Bearer(secret) = auth else {
                    return false;
                };
                if value.trim() != format!("Bearer {secret}") {
                    return false;
                }
                authenticated = true;
            }
            k if k.starts_with("sec-") && matches!(auth, Auth::Bearer(_)) => return false,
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
    seen && authenticated
}
fn request(s: &mut TcpStream, host: &str, auth: Auth<'_>, until: Deadline) -> io::Result<bool> {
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
            return Ok(std::str::from_utf8(&data[..used]).is_ok_and(|r| authorized(r, host, auth)));
        }
    }
    Ok(false)
}
#[cfg(test)]
fn serve(
    listener: TcpListener,
    token: &str,
    until: Deadline,
    fetch: impl FnOnce() -> Result<String>,
) -> Result<()> {
    let mut once = Some(fetch);
    relay(listener, Auth::Link(token), until, 1, || {
        once.take().unwrap()()
    })
}

fn relay(
    listener: TcpListener,
    auth: Auth<'_>,
    until: Deadline,
    mut budget: u8,
    mut fetch: impl FnMut() -> Result<String>,
) -> Result<()> {
    let host = listener.local_addr().map_err(local)?.to_string();
    listener.set_nonblocking(true).map_err(local)?;
    let mut listener = Some(listener);
    let mut remaining = 24;
    while !until.expired() && remaining > 0 {
        let (mut stream, peer) = match listener.as_ref().unwrap().accept() {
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
            || !request(&mut stream, &host, auth, until).unwrap_or(false)
            || until.expired()
        {
            let _ = stream.write_all(DENIED.as_bytes());
            continue;
        }
        // Spend the request before dispatch. Any ambiguous outcome closes
        // the entire relay, including any unused budget.
        budget -= 1;
        if budget == 0 {
            drop(listener.take());
        }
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
        if budget == 0 {
            return Ok(());
        }
    }
    Err(error(EXPIRED))
}
fn prepare(id: &str, port: &str) -> Result<(Target, Deadline, u64)> {
    let bad = || error("expected a full Cell ID and port 1024-65535");
    if !id.strip_prefix("c-").is_some_and(|s| {
        s.len() == 32
            && s.bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    }) {
        return Err(bad());
    }
    if !port.bytes().all(|b| b.is_ascii_digit()) {
        return Err(bad());
    }
    let port = port
        .parse::<u16>()
        .ok()
        .filter(|p| *p >= 1024)
        .ok_or_else(bad)?;
    let target = Target::read(id, port, &crate::fleet::preview_call(&["status", id])?)?;
    // Round down the remaining lease, including the current partial second.
    let timeout = Duration::from_secs(target.expires)
        .saturating_sub(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_| error(EXPIRED))?,
        )
        .as_secs()
        .min(60);
    if timeout < 2 {
        return Err(error(EXPIRED));
    }
    let until = Deadline::new(Duration::from_secs(timeout));
    Ok((target, until, timeout))
}

pub fn open_app(id: &str, port: &str) -> Result<()> {
    let (target, until, _) = prepare(id, port)?;
    app::run(target, until)
}

pub fn forward(id: &str, port: &str, count: &str, json_only: bool) -> Result<()> {
    if !count.bytes().all(|b| b.is_ascii_digit()) {
        return Err(error("HTTP request limit must be 1-8"));
    }
    let count = count
        .parse::<u8>()
        .ok()
        .filter(|n| (1..=8).contains(n))
        .ok_or_else(|| error("HTTP request limit must be 1-8"))?;
    listen(id, port, json_only, Some(count))
}

pub fn run(id: &str, port: &str, json_only: bool) -> Result<()> {
    listen(id, port, json_only, None)
}

fn listen(id: &str, port: &str, json_only: bool, count: Option<u8>) -> Result<()> {
    let (target, until, timeout) = prepare(id, port)?;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(local)?;
    let mut bytes = [0; 16];
    File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut bytes))
        .map_err(local)?;
    let token = format!("{:032x}", u128::from_be_bytes(bytes));
    let host = listener.local_addr().map_err(local)?;
    let url = format!("http://{host}/{token}");
    let auth = if let Some(limit) = count {
        if json_only {
            println!(
                "{}",
                json!({"url":format!("http://{host}/"),"token":token,"cell":target.reference,"port":target.port,"requests":limit,"seconds":timeout})
            );
        } else {
            println!(
                "Private HTTP forward for up to {limit} GETs within {timeout}s. Keep the token private.\nGET http://{host}/\nAuthorization: Bearer {token}"
            );
        }
        Auth::Bearer(&token)
    } else {
        if json_only {
            println!(
                "{}",
                json!({"url":url,"cell":target.reference,"port":port,"seconds":timeout})
            );
        } else {
            println!(
                "Open once in a private window within {timeout}s. Keep this link private.\n{url}"
            );
        }
        Auth::Link(&token)
    };
    io::stdout().flush().map_err(local)?;
    relay(listener, auth, until, count.unwrap_or(1), move || {
        let target = target.clone();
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
