use bytes::{BufMut, BytesMut};
use std::hint::black_box;

fn main() {
    let bytes = BytesMut::new();
    let value = black_box(serde_json::Value::Null);
    let mut writer = bytes.writer();
    let _ = black_box(serde_json::to_writer(&mut writer, &value));
    let i = black_box(-21_i64);
    let u = black_box(29_u64);
    let _ = black_box(serde_json::to_writer(&mut writer, &i));
    let _ = black_box(serde_json::to_writer(&mut writer, &u));
    let mut buf = itoa::Buffer::new();
    let _ = black_box(buf.format(i));
    let _ = black_box(buf.format(u));
    let _ = black_box(serde_json::to_writer(&mut writer, &vec![(i,u),(i,u)]));
    let _ = black_box(serde_json::to_writer(&mut writer, &[u,i as u64]));
    let _ = black_box(serde_json::to_writer(&mut writer, &[u as i64,i]));
    let _ = black_box(serde_json::to_writer_pretty(&mut writer, &value));
    let n = black_box(23_u32);
    let _ = black_box(serde_json::to_writer(&mut writer, &n));
    let _ = black_box(serde_json::to_writer(&mut writer, &[n,n]));
    let _ = black_box(buf.format(n));
    let number = black_box(serde_json::Number::from(12));
    let _ = black_box(serde_json::to_writer(&mut writer, &number));
}
