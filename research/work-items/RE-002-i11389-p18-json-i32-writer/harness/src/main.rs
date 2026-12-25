//! serde_json 1.0.154 compact i32 writer into a Vec<u8> (itoa 1.0.11, overflow checks), kept out of line.
use std::hint::black_box;

#[inline(never)]
fn write_i32(buf: &mut Vec<u8>, n: i32) -> serde_json::Result<()> {
    serde_json::to_writer(buf, &n)
}

#[inline(never)]
fn write_i64(buf: &mut Vec<u8>, n: i64) -> serde_json::Result<()> {
    serde_json::to_writer(buf, &n)
}

#[inline(never)]
fn write_u64(buf: &mut Vec<u8>, n: u64) -> serde_json::Result<()> {
    serde_json::to_writer(buf, &n)
}

fn main() {
    let _ = black_box(write_i32(&mut Vec::new(), black_box(-7)));
    let mut buf = Vec::new();
    let _ = black_box(write_i64(&mut buf, black_box(-23)));
    let _ = black_box(write_u64(&mut buf, black_box(31)));
    let value = black_box(serde_json::Value::Null);
    let _ = black_box(serde_json::to_writer(&mut buf, &value));
    let _ = black_box(serde_json::to_writer(&mut buf, &vec![value.clone(), value]));
    black_box(buf);
}
