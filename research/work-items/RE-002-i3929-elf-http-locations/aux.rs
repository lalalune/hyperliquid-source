#![forbid(unsafe_code)]
use bytes::{Buf, BufMut};
use http::{header::Entry, HeaderMap, HeaderValue};
use tokio::sync::broadcast;

pub fn headers(map: &mut HeaderMap, other: HeaderMap, value: HeaderValue) {
    if map.get("content-type").is_some() {
        map.insert("content-type", value.clone());
    }
    map.extend(other);
    match map.entry("user-agent") {
        Entry::Occupied(mut entry) => entry.append(value),
        Entry::Vacant(entry) => {
            entry.insert_entry(value);
        }
    }
}

pub fn buffer(out: &mut Vec<u8>, input: &[u8], n: usize) -> bytes::Bytes {
    std::hint::black_box(out as &mut dyn BufMut);
    input.take(n).copy_to_bytes(n)
}

pub async fn channel(n: usize) {
    let (tx, mut rx) = broadcast::channel(n);
    let _ = tx.send(n);
    let _ = rx.recv().await;
    tokio::task::yield_now().await;
    let _ = tokio::net::TcpStream::connect("localhost").await;
    if let Ok(listener) = tokio::net::TcpListener::bind("localhost").await {
        let _ = listener.accept().await;
    }
}

pub async fn wait(
    rx: &mut tokio::sync::mpsc::Receiver<u8>,
    sem: std::sync::Arc<tokio::sync::Semaphore>,
) {
    if let Ok(_guard) = sem.acquire_owned().await {
        if let Some(value) = rx.recv().await {
            tokio::task::block_in_place(|| std::hint::black_box(value));
        }
    }
}
