use rust_decimal::Decimal;
use serde::{Deserialize, Serialize};
use status::{decimal_from_f64, Status};
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// Exact decimal text first. Anything else, such as an exponent form or too
/// many digits, goes through `f64`.
pub fn parse_decimal(text: &str) -> Result<Decimal, Status> {
    Decimal::from_str_exact(text).or_else(|_| {
        let value = text.parse::<f64>().map_err(|_| Status::V176)?;
        decimal_from_f64(value)
    })
}

/// Ordinary users of `Decimal`. They give its drop glue and serializers a
/// codegen unit of their own, as in a large crate.
#[derive(Serialize, Deserialize)]
struct Row {
    one: Decimal,
    maybe: Option<Decimal>,
    many: Vec<Decimal>,
}

#[inline(never)]
fn decimal_users(text: &str) {
    let bytes = text.as_bytes();
    if let Ok(row) = &black_box(serde_json::from_str::<Row>(text)) {
        let _ = black_box((serde_json::to_string(row), serde_json::to_value(row)));
        let _ = black_box((rmp_serde::to_vec(row), rmp_serde::to_vec_named(row)));
    }
    let _ = black_box(serde_json::from_slice::<Row>(bytes));
    let _ = black_box(serde_json::from_reader::<_, Row>(bytes));
    let _ = black_box(serde_json::from_value::<Row>(serde_json::Value::Null));
    let _ = black_box(rmp_serde::from_slice::<Row>(bytes));
    let _ = black_box(rmp_serde::from_read::<_, Row>(bytes));
    let _ = black_box((Decimal::from_str_exact(text), Decimal::from_scientific(text)));
}

#[inline(never)]
fn status_users(which: usize) -> Status {
    match which {
        0 => Status::V3(String::new(), [0; 11]),
        1 => Status::V10([1; 20]),
        _ => Status::V12("other".into()),
    }
}

fn main() {
    let text = black_box("1.5");
    let parse: fn(&str) -> Result<Decimal, Status> = parse_decimal;
    let _ = black_box(black_box(parse)(text));
    drop(black_box(status_users(black_box(1))));
    drop(black_box(status_users(black_box(2))));
    let _ = black_box(Decimal::from_f64_retain(black_box(2.0)));
    decimal_users(text);
}
