#![forbid(unsafe_code)]

use info_api_json_serializers_wave1_115::{keep_ser_fns, m2};
use std::hint::black_box;

fn main() {
    let fns = black_box(keep_ser_fns());
    let mut buf = black_box(Vec::<u8>::new());
    let mut v64 = black_box(Vec::<u64>::new());
    m2::keep_poly_vec(&mut v64, black_box(&[1u64, 2]));
    let mut ser = serde_json::Serializer::new(&mut buf);
    let _ = black_box(m2::keep_entry_str(&mut ser, "k", "v"));
    let _ = black_box(m2::keep_entry_string(&mut ser, "k", &String::new()));
    let _ = black_box(m2::keep_entry_opt_string(&mut ser, "k", &None));
    let _ = black_box(m2::keep_entry_vec_string(&mut ser, "k", &Vec::new()));
    let _ = black_box(m2::keep_entry_set24(&mut ser, "k", &m2::Set24(0, 0, 0)));
    let _ = black_box(m2::keep_entry_user(&mut ser, "k", &m2::User([0; 20])));
    let _ = black_box(m2::keep_entry_vec_user(&mut ser, "k", &Vec::new()));
    let _ = black_box(m2::keep_entry_val8(&mut ser, "k", &m2::Val8(0)));
    let _ = black_box(m2::keep_entry_val16(&mut ser, "k", &m2::Val16([0; 2])));
    let _ = black_box(m2::keep_entry_u32(&mut ser, "k", &0u32));
    let _ = black_box(m2::keep_entry_bool(&mut ser, "k", &false));
    let _ = black_box(m2::keep_entry_opaque4(&mut ser, "k", &m2::Opaque4(0)));
    let _ = black_box(m2::keep_entry_map32(&mut ser, "k", &m2::Map32([0; 3], 0)));
    let _ = black_box(m2::keep_entry_vec_val8(&mut ser, "k", &Vec::new()));
    let _ = black_box(m2::keep_entry_vec_val16(&mut ser, "k", &Vec::new()));
    println!("{}", fns[0]);
}
