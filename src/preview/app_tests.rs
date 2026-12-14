use super::*;

#[test]
fn no_fetch_until_browser_ready() {
    let no_fetch = || panic!("browser never ready");
    for ready in ["", "read", "broken"] {
        assert_eq!(
            exchange(
                &mut ready.as_bytes(),
                &mut Vec::new(),
                Deadline::new(Duration::from_secs(3)),
                no_fetch
            ),
            Err(error(UNAVAILABLE))
        );
    }
    assert_eq!(
        exchange(
            &mut "ready\n".as_bytes(),
            &mut Vec::new(),
            Deadline::new(Duration::ZERO),
            no_fetch
        ),
        Err(error(EXPIRED))
    );
}

#[test]
fn preserve_fetch_error_and_send_only_the_document_and_deadline() {
    let deadline = Deadline::new(Duration::from_secs(3));
    let lost = json!({"error":"controller session lost", "request_id":"id"});
    let mut input = Vec::new();
    assert_eq!(
        exchange(&mut "ready\n".as_bytes(), &mut input, deadline, || Err(
            lost.clone()
        )),
        Err(lost)
    );
    assert!(input.is_empty());
    let body = "✓".repeat(20000);
    exchange(&mut "ready\n".as_bytes(), &mut input, deadline, || {
        Ok(body.clone())
    })
    .unwrap();
    let request: serde_json::Value = serde_json::from_slice(&input).unwrap();
    assert_eq!(request.as_object().unwrap().len(), 3);
    assert_eq!(request["body"], body);
    assert_eq!(
        request["until_ms"],
        deadline
            .wall
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64
    );
    assert!((1..=3000).contains(&request["left_ms"].as_u64().unwrap()));
}

#[test]
#[ignore = "Requires Python Playwright and its Chromium headless shell"]
fn chromium_viewer_closes_on_deadline() {
    let start = Instant::now();
    let viewer = concat!(
        "__name__ = 'fixture'\n",
        include_str!("app.py"),
        "\nsys.exit(main(headless=True))\n"
    );
    supervise(viewer, Deadline::new(Duration::from_secs(4)), || {
        Ok("<button>Example</button>".to_owned())
    })
    .unwrap();
    assert!(start.elapsed() >= Duration::from_millis(3900));
    assert!(start.elapsed() < Duration::from_secs(7));
}

#[test]
#[ignore = "Requires Python Playwright and its Chromium headless shell"]
fn failed_fetch_cleans_up_before_returning_the_error() {
    let root = tempfile::tempdir().unwrap();
    let viewer = format!(
        "__name__ = 'fixture'\n{}\nimport tempfile\ntempfile.tempdir = {}\nassert main(headless=True) == 0\nopen(os.path.join(tempfile.tempdir,'closed'),'xb').close()\n",
        include_str!("app.py"),
        json!(root.path()),
    );
    let lost = json!({"error":"controller session lost","request_id":"id"});
    let reply = lost.clone();
    assert_eq!(
        supervise(
            &viewer,
            Deadline::new(Duration::from_secs(10)),
            move || Err(reply)
        ),
        Err(lost)
    );
    assert!(root.path().join("closed").exists());
    assert_eq!(root.path().read_dir().unwrap().count(), 1);
}

#[cfg(unix)]
#[test]
#[ignore = "Starts a disposable process group to test bounded shutdown"]
fn stalled_viewer_stops_with_its_helper() {
    let root = tempfile::tempdir().unwrap();
    let marker = root.path().join("child");
    let viewer = format!(
        r#"import os, sys, time, subprocess
assert os.getpgrp() == os.getpid()
helper = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(20)"])
with open({}, "x") as f: f.write(str(helper.pid))
print("ready", flush=True)
sys.stdin.buffer.read()
time.sleep(20)"#,
        json!(marker)
    );
    let start = Instant::now();
    assert_eq!(
        supervise(&viewer, Deadline::new(Duration::from_secs(1)), || Ok(
            String::new()
        )),
        Err(error(EXPIRED))
    );
    assert!(start.elapsed() < SHUTDOWN + Duration::from_secs(3));
    let pid = std::fs::read_to_string(marker).unwrap();
    let alive = || {
        Command::new("/bin/kill")
            .args(["-0", &pid])
            .stderr(Stdio::null())
            .status()
            .unwrap()
            .success()
    };
    for _ in 0..20 {
        if !alive() {
            return;
        }
        thread::sleep(Duration::from_millis(50));
    }
    panic!("viewer helper still running");
}
