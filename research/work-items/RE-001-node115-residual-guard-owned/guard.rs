use serde::Serialize;
use std::hint::black_box;
#[derive(Serialize)]
struct Guard {
    err_duration: Duration,
    first_err_time: Option<chrono::NaiveDateTime>,
    last_err_time: Option<chrono::NaiveDateTime>,
}
#[derive(Serialize)]
struct Duration(f64);
fn main() {
    black_box(owned as fn(_, _) -> _);
    black_box(rmp_serde::to_vec::<Guard> as fn(_) -> _);
    black_box(rmp_serde::to_vec::<Vec<Guard>> as fn(_) -> _);
    black_box(rmp_serde::to_vec::<Option<chrono::NaiveDateTime>> as fn(_) -> _);
    black_box(rmp_serde::to_vec::<chrono::NaiveDateTime> as fn(_) -> _);
}
fn owned(
    v: &Guard,
    s: &mut rmp_serde::Serializer<Vec<u8>>,
) -> Result<(), rmp_serde::encode::Error> {
    v.serialize(s)
}
