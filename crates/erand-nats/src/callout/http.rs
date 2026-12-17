//! Hardened minimal `/metrics`, `/healthz`, `/readyz` HTTP/1.1 listener (`tokio` only, zero HTTP frameworks).

use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// Upper bound for the request line + headers.
pub const MAX_REQUEST_HEAD: usize = 8 * 1024;
/// Deadline for the complete request head.
pub const HEAD_TIMEOUT: Duration = Duration::from_secs(5);
/// Concurrent connection cap.
pub const MAX_CONNECTIONS: usize = 16;

/// Routes exposed on `/metrics`, `/healthz`, and `/readyz`.
pub trait Routes: Clone + Send + Sync + 'static {
    /// Prometheus text exposition (0.0.4) of one scrape.
    fn metrics(&self) -> impl Future<Output = String> + Send;
    /// Readiness check (`Err` carries a fixed `&'static str` reason).
    fn ready(&self) -> impl Future<Output = Result<(), &'static str>> + Send;
}

fn respond(status: &str, ctype: &str, extra: &str, body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n{extra}Connection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

fn text(status: &str, body: &str) -> Vec<u8> {
    respond(status, "text/plain; charset=utf-8", "", body)
}

#[derive(Debug, PartialEq, Eq)]
enum Head {
    Ok(String, String),
    TooLarge,
    Bad,
}

fn parse_head(head: &[u8]) -> Head {
    let Ok(s) = std::str::from_utf8(head) else {
        return Head::Bad;
    };
    let mut lines = s.split("\r\n");
    let line = lines.next().unwrap_or("");
    let mut parts = line.split(' ');
    let (Some(m), Some(t), Some(v), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Head::Bad;
    };
    if !(v == "HTTP/1.1" || v == "HTTP/1.0")
        || m.is_empty()
        || !m.bytes().all(|b| b.is_ascii_uppercase())
        || !t.starts_with('/')
        || !t.bytes().all(|b| b.is_ascii_graphic())
    {
        return Head::Bad;
    }
    for h in lines {
        if h.is_empty() {
            continue;
        }
        let Some((k, val)) = h.split_once(':') else {
            return Head::Bad;
        };
        let k = k.trim();
        if k.eq_ignore_ascii_case("transfer-encoding") {
            return Head::Bad;
        }
        if k.eq_ignore_ascii_case("content-length") && val.trim() != "0" {
            return Head::Bad;
        }
    }
    Head::Ok(m.to_string(), t.to_string())
}

async fn read_head(s: &mut TcpStream) -> Head {
    let mut buf = vec![0u8; MAX_REQUEST_HEAD];
    let mut n = 0;
    loop {
        if n == buf.len() {
            return Head::TooLarge;
        }
        match s.read(&mut buf[n..]).await {
            Ok(0) | Err(_) => return Head::Bad,
            Ok(k) => {
                let from = n.saturating_sub(3);
                n += k;
                if let Some(i) = buf[from..n].windows(4).position(|w| w == b"\r\n\r\n") {
                    return parse_head(&buf[..from + i + 4]);
                }
            }
        }
    }
}

async fn route<R: Routes>(r: &R, method: &str, target: &str) -> Vec<u8> {
    match (method, target) {
        ("GET", "/metrics") => respond(
            "200 OK",
            "text/plain; version=0.0.4; charset=utf-8",
            "",
            &r.metrics().await,
        ),
        ("GET", "/healthz") => text("200 OK", "ok\n"),
        ("GET", "/readyz") => match r.ready().await {
            Ok(()) => text("200 OK", "ready\n"),
            Err(why) => text("503 Service Unavailable", &format!("not ready: {why}\n")),
        },
        (_, "/metrics" | "/healthz" | "/readyz") => respond(
            "405 Method Not Allowed",
            "text/plain; charset=utf-8",
            "Allow: GET\r\n",
            "method not allowed\n",
        ),
        _ => text("404 Not Found", "not found\n"),
    }
}

async fn handle<R: Routes>(mut s: TcpStream, r: R) {
    let out = match tokio::time::timeout(HEAD_TIMEOUT, read_head(&mut s)).await {
        Err(_) => text("408 Request Timeout", "request timeout\n"),
        Ok(Head::TooLarge) => text(
            "431 Request Header Fields Too Large",
            "request head too large\n",
        ),
        Ok(Head::Bad) => text("400 Bad Request", "bad request\n"),
        Ok(Head::Ok(m, t)) => route(&r, &m, &t).await,
    };
    let _ = tokio::time::timeout(HEAD_TIMEOUT, s.write_all(&out)).await;
    let _ = s.shutdown().await;
    let mut sink = [0u8; 4096];
    let mut left = 64 * 1024usize;
    let _ = tokio::time::timeout(Duration::from_secs(1), async {
        while left > 0 {
            match s.read(&mut sink).await {
                Ok(0) | Err(_) => break,
                Ok(n) => left = left.saturating_sub(n),
            }
        }
    })
    .await;
}

/// Binds the TCP endpoint.
pub async fn bind(listen: SocketAddr) -> std::io::Result<TcpListener> {
    TcpListener::bind(listen).await
}

/// Serves `/metrics`, `/healthz`, and `/readyz` until aborted.
pub async fn serve<R: Routes>(listener: TcpListener, routes: R) {
    let limit = Arc::new(tokio::sync::Semaphore::new(MAX_CONNECTIONS));
    loop {
        let Ok((s, _)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_millis(50)).await;
            continue;
        };
        let Ok(permit) = limit.clone().try_acquire_owned() else {
            drop(s);
            continue;
        };
        let r = routes.clone();
        tokio::spawn(async move {
            handle(s, r).await;
            drop(permit);
        });
    }
}
