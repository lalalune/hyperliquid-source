use serde::{__private229::de::ContentDeserializer, Deserialize};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
type D<'a> = ContentDeserializer<'a, rmp_serde::decode::Error>;
#[derive(Deserialize)]
struct Time(InnerTime);
#[derive(serde::Deserialize)]
pub struct InnerTime(pub chrono::NaiveDateTime);
mod bytes;
#[derive(Deserialize)]
struct Address(bytes::H160);
#[derive(Deserialize)]
struct CSigner(Address);
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
enum CSignerAction {
    UnjailSelf,
    JailSelf,
    VoteJail { signer: CSigner, jail_until: Time },
}
type Mp = rmp_serde::Deserializer<rmp_serde::decode::ReadRefReader<'static, [u8]>>;
type FileMp =
    rmp_serde::Deserializer<rmp_serde::decode::ReadReader<std::io::BufReader<std::fs::File>>>;
fn main() {
    std::hint::black_box(CSignerAction::deserialize::<&mut Mp> as fn(_) -> _);
    std::hint::black_box(CSignerAction::deserialize::<&mut FileMp> as fn(_) -> _);
    std::hint::black_box(Address::deserialize::<D> as fn(_) -> _);
    std::hint::black_box(
        <rmp_serde::decode::Error as serde::de::Error>::unknown_field as fn(_, _) -> _,
    );
    std::hint::black_box(CSignerAction::deserialize::<D> as fn(_) -> _);
}
