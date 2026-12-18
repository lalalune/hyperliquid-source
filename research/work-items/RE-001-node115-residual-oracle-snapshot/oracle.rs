use serde::Serialize;
use std::hint::black_box;
#[derive(Serialize)]
struct OracleSnapshot {
    pxs2: Vec<OracleKindMap>,
}
#[derive(Serialize)]
struct OracleKindMap([OraclePx; 3]);
#[derive(Serialize)]
struct OraclePx {
    u: chrono::NaiveDateTime,
    p: u64,
    d: u64,
}
type Buffer = rmp_serde::Serializer<Vec<u8>>;
fn main() {
    black_box(<OracleSnapshot as Serialize>::serialize::<&mut Buffer> as fn(_, _) -> _);
    black_box(rmp_serde::to_vec::<OracleSnapshot> as fn(_) -> _);
}
