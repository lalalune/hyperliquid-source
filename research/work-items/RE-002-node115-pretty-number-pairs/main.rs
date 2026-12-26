use serde_core::Serialize;
type Pretty =
    serde_json::Serializer<&'static mut Vec<u8>, serde_json::ser::PrettyFormatter<'static>>;
fn keep<T: Serialize>() {
    let f: fn(&T, &'static mut Pretty) -> serde_json::Result<()> = T::serialize;
    std::hint::black_box(f);
}
fn reserve<T>(v: &mut Vec<T>, n: usize) {
    v.reserve(n)
}
fn main() {
    type Seq = <&'static mut Pretty as serde_core::Serializer>::SerializeTuple;
    std::hint::black_box(
        <Seq as serde_core::ser::SerializeTuple>::end as fn(Seq) -> serde_json::Result<()>,
    );

    std::hint::black_box(
        itoa::Buffer::format::<u64> as for<'a> fn(&'a mut itoa::Buffer, u64) -> &'a str,
    );
    keep::<[Element; 2]>();
    std::hint::black_box(reserve::<u16> as fn(_, _));
    std::hint::black_box(reserve::<u32> as fn(_, _));
    std::hint::black_box(reserve::<u64> as fn(_, _));
    std::hint::black_box(reserve::<[u64; 5]> as fn(_, _));
}

#[cfg(plain)]
type Element = u64;
#[cfg(narrow)]
type Element = std::cell::Cell<u32>;
#[cfg(not(any(plain, narrow)))]
type Element = std::cell::Cell<u64>;
