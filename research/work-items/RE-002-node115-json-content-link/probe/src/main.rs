use serde::Deserialize;
use std::hint::black_box;

extern crate json_content_check;

#[derive(Deserialize)]
#[serde(untagged)]
enum Field {
    Id(u64),
    Label(String),
    Pair(u64, u64),
}

#[derive(Deserialize)]
struct Header {
    field: Field,
}

#[derive(Deserialize)]
struct Record {
    #[serde(flatten)]
    header: Header,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Row {
    Packed(Field),
    Object(Record),
}

fn main() {
    let bytes = black_box(br#"{"field":1}"#);
    if let Ok(row) = serde_json::from_slice::<Row>(bytes) {
        let field = match row {
            Row::Packed(value) => value,
            Row::Object(record) => record.header.field,
        };
        match field {
            Field::Id(n) => {
                black_box(n);
            }
            Field::Label(s) => {
                black_box(s);
            }
            Field::Pair(a, b) => {
                black_box((a, b));
            }
        }
    }
}
