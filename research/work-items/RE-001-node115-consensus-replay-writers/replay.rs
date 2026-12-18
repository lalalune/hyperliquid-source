use crate::records::Writer;
use chrono::NaiveDateTime;
type Detail = [u64; 5];
type Key = [u64; 4];
pub enum Inner {
    Number(u64),
    Other(Detail),
    Rows(Vec<u8>, Detail),
    Fixed(Detail),
}
pub enum Event {
    Nested(Inner),
    Batch(Vec<u8>, [u64; 7]),
    A,
    B,
    C,
    D,
    Left(Key, u64),
    Right(Key, u64),
    Duration(f64),
}
pub enum Borrowed<'a> {
    Number(u64),
    Other(&'a Detail),
    Rows(Detail, &'a [u8]),
    Fixed(Detail),
    Batch(&'a Event),
    A,
    B,
    C,
    D,
    Left(u64, &'a Key),
    Right(u64, &'a Key),
    Duration(f64),
}
#[inline(never)]
// ABI fixture only. Neither encoder models the payload or runs.
fn encode_output(record: &Detail, mode: bool, name: &str) -> Vec<u8> {
    std::hint::black_box((record, mode, name));
    name.as_bytes().to_vec()
}
#[inline(never)]
fn encode_input(record: &Borrowed, mode: bool, name: &str) -> Vec<u8> {
    std::hint::black_box((record, mode, name));
    name.as_bytes().to_vec()
}
#[inline(never)]
pub fn output(writer: &mut Writer, now: NaiveDateTime, data: &Detail) {
    writer.bytes(now, &encode_output(data, false, "consensus replay output"));
    writer.flush();
}
#[inline(never)]
pub fn input(writer: &mut Writer, now: NaiveDateTime, data: &Event) {
    let wire = match data {
        Event::Nested(item) => match item {
            Inner::Number(v) => Borrowed::Number(*v),
            Inner::Other(v) => Borrowed::Other(v),
            Inner::Rows(v, m) => Borrowed::Rows(*m, v),
            Inner::Fixed(v) => Borrowed::Fixed(*v),
        },
        Event::Batch(..) => Borrowed::Batch(data),
        Event::A => Borrowed::A,
        Event::B => Borrowed::B,
        Event::C => Borrowed::C,
        Event::D => Borrowed::D,
        Event::Left(k, v) => Borrowed::Left(*v, k),
        Event::Right(k, v) => Borrowed::Right(*v, k),
        Event::Duration(t) => Borrowed::Duration(*t),
    };
    writer.bytes(now, &encode_input(&wire, false, "consensus replay input"));
}
#[inline(never)]
pub fn keep() {
    std::hint::black_box(output as *const ());
    std::hint::black_box(input as *const ());
    std::hint::black_box(encode_output as *const ());
    std::hint::black_box(encode_input as *const ());
}
