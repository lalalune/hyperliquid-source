use std::hint::black_box as bb; #[global_allocator] static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use jsonrpsee_types::Id;
fn main() { println!("{}", jsonrpsee_response_p10::resp_tg(Id::Number(1), jsonrpsee_response_p10::tg::W { id: 1, k: jsonrpsee_response_p10::tg::K::B { x: 2 } }, bb(99)).to_json().get().len()); println!("{}", jsonrpsee_response_p10::pr::r("1", bb(2))); println!("{}", jsonrpsee_response_p10::v::filler2(bb(6))); println!("{}", jsonrpsee_response_p10::pq::q("1", b"2", &serde_json::json!(3))); let ps = std::env::args().last().unwrap(); println!("{}", jsonrpsee_response_p10::pz::z(&ps)); println!("{}", jsonrpsee_response_p10::pp::p1(&ps) + jsonrpsee_response_p10::pp::p2(&ps) + jsonrpsee_response_p10::pp::p3(&ps));
    if std::env::var("OFFS").is_ok() { use jsonrpsee_types::Response as R; use jsonrpsee_response_p10::standin::*; use std::mem::offset_of as o;
        macro_rules! p { ($t:ty) => { println!("{} size {:#x} payload {:#x} id {:#x} jsonrpc {:#x}", stringify!($t), std::mem::size_of::<R<$t>>(), o!(R<$t>, payload), o!(R<$t>, id), o!(R<$t>, jsonrpc)); } }
        p!(String); p!(S<12>); p!(S<13>); p!(S<14>); p!(Option<O64<118>>); p!(Option<O128<66>>); p!(bool); return; }  println!("{}", jsonrpsee_response_p10::u::filler(bb(5)));
    let n = bb(std::env::args().count()); println!("{}", jsonrpsee_response_p10::cstr(n as u64));
    let a = jsonrpsee_response_p10::resp_u64(Id::Number(n as u64), n as u64, bb(1 << 20));
    let b = jsonrpsee_response_p10::resp_str(Id::Number(1), "x".repeat(n), bb(1 << 20));
    let c = jsonrpsee_response_p10::resp_vec(Id::Number(2), vec!["y".into(); n], bb(1 << 20));
    let d = jsonrpsee_response_p10::resp_json(Id::Number(3), serde_json::json!({"k": n}), bb(1 << 20));
    println!("{} {} {} {}", a.to_json().get().len(), b.to_json().get().len(), c.to_json().get().len(), d.to_json().get().len());
    let mut x = Vec::new(); jsonrpsee_response_p10::grow64(&mut x, bb(3)); let mut y = Vec::new(); jsonrpsee_response_p10::grow24(&mut y, bb(3)); println!("{} {}", x.capacity(), y.capacity());
    let e = jsonrpsee_response_p10::resp_map(Id::Number(4), std::collections::BTreeMap::from([("a".to_string(), "b".repeat(n))]), bb(1 << 20));
    let f = jsonrpsee_response_p10::resp_blk(Id::Number(5), jsonrpsee_response_p10::Blk { hash: "h".repeat(n), miner: "m".into(), number: n as u64, tag: None }, bb(1 << 20));
    let g = jsonrpsee_response_p10::resp_vblk(Id::Number(6), vec![], bb(1 << 20));
    let h = jsonrpsee_response_p10::resp_ostr(Id::Number(7), Some("o".repeat(n)), bb(1 << 20));
    let i = jsonrpsee_response_p10::resp_tx(Id::Number(8), vec![], bb(1 << 20));
    let j = jsonrpsee_response_p10::resp_hx(Id::Number(9), vec![jsonrpsee_response_p10::Hx("q".repeat(n))], bb(1 << 20));
    println!("{} {} {} {} {} {}", e.to_json().get().len(), f.to_json().get().len(), g.to_json().get().len(), h.to_json().get().len(), i.to_json().get().len(), j.to_json().get().len());
    {
        use jsonrpsee_response_p10::r::*; use jsonrpsee_response_p10::standin::*; let k = bb(1usize << 20);
        let z = |m: jsonrpsee_core::server::MethodResponse| m.to_json().get().len();
        let s = z(r_bool(Id::Number(1), n > 3, k)) + z(r_u64(Id::Number(1), alloy_primitives::U64::from(n), k)) + z(r_u256(Id::Number(1), alloy_primitives::U256::from(n), k))
          + z(r_ou256(Id::Number(1), bb(None), k)) + z(r_bytes(Id::Number(1), alloy_primitives::Bytes::from(vec![n as u8]), k))
          + z(r_s13(Id::Number(1), S { s: "s".repeat(n), pad: [n as u64; 13] }, k)) + z(r_s14(Id::Number(1), S { s: "s".repeat(n), pad: [n as u64; 14] }, k)) + z(r_s12(Id::Number(1), S { s: "s".repeat(n), pad: [n as u64; 12] }, k)) + z(r_vs13(Id::Number(1), bb(vec![]), k)) + z(r_vs14(Id::Number(1), bb(vec![]), k)) + z(r_vs12(Id::Number(1), bb(vec![]), k)) + z(r_vo64(Id::Number(1), bb(vec![]), k)) + z(r_o64(Id::Number(1), bb(None), k)) + z(r_o128a(Id::Number(1), bb(None), k))
          + z(r_o128b(Id::Number(1), bb(None), k)) + z(r_vo128a(Id::Number(1), bb(None), k)) + z(r_vo128b(Id::Number(1), bb(None), k));
        println!("{s}"); let t = z(jsonrpsee_response_p10::sc::c_o64(Id::Number(1), bb(None), k)) + z(jsonrpsee_response_p10::sc::c_o128(Id::Number(1), bb(None), k)) + z(jsonrpsee_response_p10::sc::c_vo128(Id::Number(1), bb(None), k)) + z(jsonrpsee_response_p10::sc::c_blk2(Id::Number(1), bb(jsonrpsee_response_p10::sc::Blk2 { hash: String::new(), miner: String::new(), number: 1, tag: None, pad: [0; 6] }), k)); println!("{t}"); println!("{}", z(jsonrpsee_response_p10::sc::c_vo64(Id::Number(1), bb(None), k)) + z(jsonrpsee_response_p10::sc::c_vblk2(Id::Number(1), bb(vec![]), k)) + z(jsonrpsee_response_p10::sc::c_b256(Id::Number(1), bb(Default::default()), k)) + z(jsonrpsee_response_p10::sc::c_cba(Id::Number(1), bb(jsonrpsee_response_p10::sc::CBA { h: Default::default() }), k)) + z(jsonrpsee_response_p10::sc::c_w128(Id::Number(1), bb(jsonrpsee_response_p10::sc::W128 { v: vec![] }), k)));
    }
}
