//! Fixture HTTP server shared by the integration tests (std only, 127.0.0.1).
#![allow(dead_code)] // each test crate uses a different subset

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

pub fn read_request(s: &mut std::net::TcpStream) -> Option<String> {
    let mut got = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let n = s.read(&mut chunk).ok()?;
        if n == 0 {
            return None;
        }
        got.extend_from_slice(&chunk[..n]);
        let text = String::from_utf8_lossy(&got).to_string();
        if let Some(i) = text.find("\r\n\r\n") {
            let len = text[..i]
                .to_ascii_lowercase()
                .lines()
                .find_map(|l| l.strip_prefix("content-length: ").map(str::to_owned))
                .and_then(|v| v.trim().parse::<usize>().ok())
                .unwrap_or(0);
            if got.len() >= i + 4 + len {
                return Some(text);
            }
        }
    }
}

/// Fixture server: `handler(request_text) -> raw HTTP response`. Counts and stores the requests.
pub struct Server {
    pub port: u16,
    pub hits: Arc<AtomicUsize>,
    pub seen: Arc<Mutex<Vec<String>>>,
}

pub fn serve(handler: impl Fn(&str) -> String + Send + Sync + 'static) -> Server {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let hits = Arc::new(AtomicUsize::new(0));
    let seen = Arc::new(Mutex::new(Vec::new()));
    let (h, sn) = (hits.clone(), seen.clone());
    let handler = Arc::new(handler);
    std::thread::spawn(move || {
        for conn in l.incoming() {
            let Ok(mut s) = conn else { continue };
            let (h, sn, handler) = (h.clone(), sn.clone(), handler.clone());
            std::thread::spawn(move || {
                let Some(req) = read_request(&mut s) else {
                    return;
                };
                h.fetch_add(1, Ordering::SeqCst);
                let resp = handler(&req);
                sn.lock().unwrap().push(req);
                let _ = s.write_all(resp.as_bytes());
            });
        }
    });
    Server { port, hits, seen }
}

pub fn http(status: &str, extra: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 {status}\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}
