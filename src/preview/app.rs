//! One fenced fetch in an ephemeral offline browser. No host HTTP listener.
use super::{Deadline, EXPIRED, Result, Target, UNIX_EPOCH, bounded, error};
use serde_json::json;
#[cfg(unix)]
use std::os::unix::process::CommandExt;
use std::{
    env,
    io::{Read, Write},
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

const UNAVAILABLE: &str =
    "offline preview unavailable; check Python 3, Playwright and sandboxed Chromium";
const SHUTDOWN: Duration = Duration::from_secs(5);

pub(super) fn run(target: Target, until: Deadline) -> Result<()> {
    supervise(include_str!("app.py"), until, move || {
        target.fetch(crate::fleet::preview_call, until)
    })
}

fn supervise(
    viewer: &str,
    until: Deadline,
    fetch: impl FnOnce() -> Result<String> + Send + 'static,
) -> Result<()> {
    if until.expired() {
        return Err(error(EXPIRED));
    }
    let mut cmd = Command::new("python3");
    cmd.current_dir("/")
        .env_clear()
        .env("PATH", "/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin")
        .args(["-E", "-B", "-c", viewer]);
    // Keep Python's user-installed Playwright package available. Chromium
    // itself gets a separate temporary home and a fresh browser profile.
    for key in [
        "HOME",
        "DISPLAY",
        "WAYLAND_DISPLAY",
        "XDG_RUNTIME_DIR",
        "XAUTHORITY",
        "PLAYWRIGHT_BROWSERS_PATH",
    ] {
        cmd.envs(env::var_os(key).map(|v| (key, v)));
    }
    // Isolate our fallback signal from the operator's terminal and every
    // other preview. Normal shutdown always goes through Python's finally.
    #[cfg(unix)]
    cmd.process_group(0);
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| error(UNAVAILABLE))?;
    let result = display(&mut child, until, fetch);
    let cleanup = finish(&mut child, until, result.is_err());
    result.and(cleanup)
}

fn display(
    child: &mut Child,
    until: Deadline,
    fetch: impl FnOnce() -> Result<String> + Send + 'static,
) -> Result<()> {
    let mut output = child.stdout.take().ok_or_else(|| error(UNAVAILABLE))?;
    let mut input = child.stdin.take().ok_or_else(|| error(UNAVAILABLE))?;
    // Wait for a real sandbox before spending the journaled GET. Both pipe
    // operations share the controller deadline, even if the driver hangs.
    bounded(until, move || {
        // A stalled controller thread must not keep the viewer pipe alive
        // after timeout. Only this outer closure owns the write end.
        exchange(&mut output, &mut input, until, || bounded(until, fetch))?;
        Ok(String::new())
    })?;
    Ok(())
}

fn finish(child: &mut Child, until: Deadline, failed: bool) -> Result<()> {
    // EOF with no document tells the viewer to close Playwright and remove
    // the temporary profile. Preserve the controller error on this path.
    let mut grace = failed.then(Instant::now);
    loop {
        match child.try_wait() {
            Ok(Some(status)) if status.success() => return Ok(()),
            Ok(Some(_)) => return Err(error(UNAVAILABLE)),
            Ok(None) => {}
            Err(_) => break,
        }
        if until.expired() {
            grace.get_or_insert_with(Instant::now);
        }
        if grace.is_some_and(|start| start.elapsed() >= SHUTDOWN) {
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    // The group leader has not been reaped, so its ID cannot be reused.
    #[cfg(unix)]
    let _ = Command::new("/bin/kill")
        .args(["-KILL", "--", &format!("-{}", child.id())])
        .env_clear()
        .stderr(Stdio::null())
        .status();
    let _ = child.kill();
    let _ = child.wait();
    Err(error(EXPIRED))
}

fn exchange(
    output: &mut impl Read,
    input: &mut impl Write,
    until: Deadline,
    fetch: impl FnOnce() -> Result<String>,
) -> Result<()> {
    let mut ready = [0; 6];
    if output.read_exact(&mut ready).is_err() || &ready != b"ready\n" {
        return Err(error(UNAVAILABLE));
    }
    if until.expired() {
        return Err(error(EXPIRED));
    }
    let body = fetch()?;
    let left = until.left();
    if left.is_zero() {
        return Err(error(EXPIRED));
    }
    let end = until
        .wall
        .duration_since(UNIX_EPOCH)
        .map_err(|_| error(EXPIRED))?;
    let payload = json!({"body": body, "until_ms": end.as_millis(), "left_ms": left.as_millis()});
    input
        .write_all(payload.to_string().as_bytes())
        .map_err(|_| error(UNAVAILABLE))?;
    Ok(())
}

#[cfg(test)]
#[path = "app_tests.rs"]
mod tests;
