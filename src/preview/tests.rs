use super::*;

const ID: &str = "c-0123456789abcdef0123456789abcdef";
fn running() -> Value {
    json!({"id":ID,"generation":1,"state":"running","network":"private","expires_at":epoch()+120})
}
#[test]
fn request_scope() {
    let valid = "GET /secret HTTP/1.1\r\nHost: 127.0.0.1:1234\r\nSec-Fetch-Site: none\r\nSec-Fetch-Mode: navigate\r\nUser-Agent: Browser\r\n\r\n";
    let check = |r: &str| authorized(r, "127.0.0.1:1234", "secret");
    assert!(check(valid));
    assert!(!check(&valid.replace("Host: 127.0.0.1:1234\r\n", "")));
    assert!(check(&valid.replace(
        "User-Agent: Browser",
        "Sec-Fetch-User: ?1\r\nSec-Fetch-Dest: document"
    )));
    for bad in [
        "Origin: null",
        "Referer: http://example.org",
        "Cookie: a=b",
        "Authorization: secret",
        "Host: 127.0.0.1:1234",
        "Transfer-Encoding: chunked",
        "Content-Length: 1",
        "Sec-Fetch-Site: cross-site",
        "Sec-Fetch-Mode: cors",
        "X-Forwarded-Host: example.org",
        " Connection: close",
        "Purpose: prefetch",
        "Sec-Purpose: prefetch",
        "Sec-Fetch-User: ?0",
        "Sec-Fetch-Dest: iframe",
        "Sec-Fetch-Dest: object",
        "Sec-Fetch-Dest: script",
    ] {
        assert!(!check(&valid.replace("User-Agent: Browser", bad)));
    }
    for (from, to) in [
        ("GET", "POST"),
        ("secret", "wrong"),
        ("secret", "secret?value"),
        ("127.0.0.1", "localhost"),
        ("1234", "1235"),
        ("HTTP/1.1", "HTTP/1.0"),
        ("Browser", "a\nb"),
    ] {
        assert!(!check(&valid.replace(from, to)));
    }
    assert!(!check(&valid.repeat(2)));
}

#[test]
fn generation_and_state_checked_on_both_sides() {
    let meta = running();
    let target = Target::read(ID, 8080, &meta).unwrap();
    for (key, value) in [
        ("generation", json!(2)),
        ("id", json!("other")),
        ("expires_at", json!(epoch())),
        ("state", json!("stopped")),
        ("network", json!("none")),
    ] {
        let mut stale = meta.clone();
        stale[key] = value;
        for position in [1, 3] {
            let mut n = 0;
            let result = target.fetch(
                |args| {
                    n += 1;
                    assert_eq!(args[1], format!("{ID}@1"));
                    if n == position {
                        return Ok(stale.clone());
                    }
                    if n == 2 {
                        assert_eq!(args[0], "fetch");
                        assert_eq!(args[2], "8080");
                        return Ok(json!({"id":ID,"body":"hidden"}));
                    }
                    Ok(meta.clone())
                },
                Deadline::new(Duration::from_secs(3)),
            );
            assert_eq!(n, position);
            assert_eq!(result.unwrap_err(), error(EXPIRED));
        }
    }
    for response in [
        json!({"id":"other","body":"bad"}),
        json!({"id":ID,"body":"x".repeat(65537)}),
        json!({"id":ID,"body":null}),
    ] {
        assert!(
            target
                .fetch(
                    |a| Ok(if a[0] == "fetch" {
                        response.clone()
                    } else {
                        meta.clone()
                    }),
                    Deadline::new(Duration::from_secs(2))
                )
                .is_err()
        );
    }
}
#[test]
fn one_use_only_and_no_authority_for_rejected_requests() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let addr = listener.local_addr().unwrap();
    let worker = thread::spawn(move || {
        serve(
            listener,
            "secret",
            Deadline::new(Duration::from_secs(5)),
            || {
                assert!(TcpStream::connect(addr).is_err());
                Ok("<html>untrusted</html>".into())
            },
        )
    });
    let get = |token: &str| {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(6))).unwrap();
        write!(s, "GET /{token} HTTP/1.1\r\n").unwrap();
        write!(s, "Host: {addr}\r\n\r\n").unwrap();
        let mut r = String::new();
        s.read_to_string(&mut r).unwrap();
        r
    };
    assert_eq!(get("wrong"), DENIED);
    let r = get("secret");
    worker.join().unwrap().unwrap();
    assert!(r.starts_with("HTTP/1.1 200 OK"));
    for header in [
        "Content-Type: text/plain",
        "Content-Security-Policy: sandbox",
        "X-Content-Type-Options: nosniff",
        "Cache-Control: no-store",
        "Referrer-Policy: no-referrer",
    ] {
        assert!(r.contains(header));
    }
    assert!(r.ends_with("\r\n\r\n<html>untrusted</html>"));
    assert!(TcpStream::connect(addr).is_err());
}

#[test]
#[ignore = "requires Python Playwright and Chromium"]
fn chromium_one_use_text_preview() {
    use std::process::{Command, Stdio};

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let addr = listener.local_addr().unwrap();
    let mut bytes = [0; 16];
    File::open("/dev/urandom")
        .unwrap()
        .read_exact(&mut bytes)
        .unwrap();
    let token = format!("{:032x}", u128::from_be_bytes(bytes));
    let body = "<script>window.ran = true</script><img src='/unexpected'>✓";
    // Never pass the one-time link on a command line or record it in test output.
    let mut browser = Command::new("python3")
        .args(["-B", "tests/preview_browser.py"])
        .env_remove("DEBUG")
        .env_remove("PWDEBUG")
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    writeln!(
        browser.stdin.take().unwrap(),
        "{}",
        json!({"port": addr.port(), "token": token, "body": body})
    )
    .unwrap();
    let mut calls = 0;
    let result = serve(
        listener,
        &token,
        Deadline::new(Duration::from_secs(20)),
        || {
            calls += 1;
            Ok(body.into())
        },
    );
    assert!(browser.wait().unwrap().success());
    result.unwrap();
    assert_eq!(calls, 1);
    assert!(TcpStream::connect(addr).is_err());
}

#[test]
fn expired_preview_never_fetches() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let addr = listener.local_addr().unwrap();
    let _client = TcpStream::connect(addr).unwrap();
    assert_eq!(
        serve(
            listener,
            "secret",
            Deadline::new(Duration::ZERO),
            || panic!()
        )
        .unwrap_err(),
        error(EXPIRED)
    );
    assert!(TcpStream::connect(addr).is_err());
}

#[test]
fn slow_controller_cannot_return_a_late_response() {
    let (tx, rx) = std::sync::mpsc::channel::<()>();
    let result = bounded(Deadline::new(Duration::from_millis(40)), move || {
        let _ = rx.recv_timeout(Duration::from_secs(1));
        Ok("too late".to_string())
    });
    drop(tx);
    assert_eq!(result, Err(error(EXPIRED)));
}

#[test]
fn sleep_cannot_extend_a_link() {
    let deadline = Deadline {
        mono: Instant::now() + Duration::from_secs(60),
        wall: UNIX_EPOCH,
    };
    assert!(deadline.expired());
    let target = Target::read(ID, 8080, &running()).unwrap();
    assert_eq!(target.fetch(|_| panic!(), deadline), Err(error(EXPIRED)));
}

#[test]
fn failures_are_private_and_consume_the_link() {
    for timeout in [true, false] {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let reason = if timeout {
            error(EXPIRED)
        } else {
            json!({"error":"connection lost","request_id":"private"})
        };
        let expected = reason.clone();
        let mut socket = TcpStream::connect(addr).unwrap();
        write!(socket, "GET /secret HTTP/1.1\r\nHost: {addr}\r\n\r\n").unwrap();
        let result = serve(
            listener,
            "secret",
            Deadline::new(Duration::from_secs(2)),
            || {
                if timeout {
                    bounded(Deadline::new(Duration::from_millis(15)), || {
                        thread::sleep(Duration::from_millis(50));
                        Ok("unavailable".into())
                    })
                } else {
                    Err(reason)
                }
            },
        );
        assert_eq!(result, Err(expected));
        let mut r = String::new();
        socket.read_to_string(&mut r).unwrap();
        assert_eq!(r, DENIED);
        assert!(TcpStream::connect(addr).is_err());
    }
}
