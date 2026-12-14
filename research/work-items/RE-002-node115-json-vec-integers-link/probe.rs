use std::hint::black_box;

#[inline(never)]
fn write_i64(buf: &mut Vec<u8>, n: i64) -> serde_json::Result<()> {
    serde_json::to_writer(buf, &n)
}

#[inline(never)]
fn write_u64(buf: &mut Vec<u8>, n: u64) -> serde_json::Result<()> {
    serde_json::to_writer(buf, &n)
}

fn main() {
    let mut buf = Vec::new();
    let _ = black_box(write_i64(&mut buf, black_box(-23)));
    let _ = black_box(write_u64(&mut buf, black_box(31)));
    let value = black_box(serde_json::Value::Null);
    let _ = black_box(serde_json::to_writer(&mut buf, &value));
    let _ = black_box(serde_json::to_writer(&mut buf, &vec![value.clone(),value]));
    black_box(buf);
}
