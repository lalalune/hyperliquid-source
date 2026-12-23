#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use std::hint::black_box as bb;
fn main() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let n = bb(std::env::args().count());
    if n > 31 { p13n::serde_json::Value::Null.io_dyn(&bb(std::io::Error::other("y"))); }
    if n > 30 { println!("{:?}", io_any(bb(std::io::Error::other("x")))); }
    if n > 5 { rt.block_on(p13n::server::serve(bb("127.0.0.1:1".parse().unwrap()))).unwrap(); }
    if n > 6 { println!("{:?}", rt.block_on(p13n::client::post(bb("https://127.0.0.1:1/".into()), bb(vec![1])))); }
    if n > 8 { println!("{:?}", rt.block_on(p13n::kvs::write_batch(bb(std::sync::Arc::new(p13n::kvs::Db(Default::default()))), bb(None))));}
    if n > 23 { println!("{:?}", rt.block_on(p13n::kvs::write_batch_3(bb(std::sync::Arc::new(p13n::kvs::Db(Default::default()))), bb(None))));}
    if n > 24 { println!("{:?}", rt.block_on(p13n::kvs::write_batch_4(bb(std::sync::Arc::new(p13n::kvs::Db(Default::default()))), bb(None))));}
    if n > 25 { println!("{:?}", rt.block_on(p13n::kvs::write_batch_5(bb(std::sync::Arc::new(p13n::kvs::Db(Default::default()))), bb(None))));}
    if n > 26 { println!("{:?}", rt.block_on(p13n::kvs::write_batch_6(bb(std::sync::Arc::new(p13n::kvs::Db(Default::default()))), bb(None))));}
    if n > 27 { println!("{:?}", rt.block_on(p13n::kvs::write_batch_7(bb(std::sync::Arc::new(p13n::kvs::Db(Default::default()))), bb(None))));}
    if n > 28 { println!("{:?}", rt.block_on(p13n::kvs::write_batch_8(bb(std::sync::Arc::new(p13n::kvs::Db(Default::default()))), bb(None))));}
    if n > 29 { println!("{:?}", rt.block_on(p13n::kvs::write_batch_9(bb(std::sync::Arc::new(p13n::kvs::Db(Default::default()))), bb(None))));}
    if n > 40 { println!("{:?}", rt.block_on(p13n::tmo::run_plain::<9>(std::time::Duration::from_secs(n as u64), p13n::tmo::Plain { a: bb([0; 9]) }))); }
    if n > 41 { println!("{:?}", rt.block_on(p13n::tmo::run_plain::<11>(std::time::Duration::from_secs(n as u64), p13n::tmo::Plain { a: bb([0; 11]) }))); }
    if n > 42 { println!("{:?}", rt.block_on(p13n::tmo::run::<130>(std::time::Duration::from_secs(n as u64), p13n::tmo::Fut { a: bb([0; 130]), v: bb(vec![]) }))); }
    if n > 43 { println!("{:?}", rt.block_on(p13n::tmo::run::<153>(std::time::Duration::from_secs(n as u64), p13n::tmo::Fut { a: bb([0; 153]), v: bb(vec![]) }))); }
    if n > 50 { println!("{:?}", rt.block_on(async { p13n::tmo::spawn_n::<114>(p13n::tmo::Fut { a: bb([0; 114]), v: bb(vec![]) }).await.ok() })); }
    if n > 51 { println!("{:?}", rt.block_on(async { p13n::tmo::spawn_n::<112>(p13n::tmo::Fut { a: bb([0; 112]), v: bb(vec![]) }).await.ok() })); }
    if n > 60 { let r = p13n::arch::BlockReader { prefix: bb(vec![1]), db: bb(std::sync::Arc::new(p13n::arch::Db2(Default::default()))), kind: bb(p13n::arch::Kind::C) };
        println!("{:?}", rt.block_on(p13n::arch::range(r.clone(), bb(1), bb(2))));
        println!("{:?}", rt.block_on(p13n::arch::block(r, bb(1)))); }
    if n > 30 { println!("{:?}", rt.block_on(p13n::kvs::read_rows(bb(std::sync::Arc::new(p13n::kvs::Db(Default::default()))), bb(None))));}
    if n > 70 { println!("{}", p13n::bxd::all(n) + p13n::bxd::all2(n)); }
    if n > 7 { println!("{:?}", rt.block_on(p13n::client::fetch(bb("https://127.0.0.1:1/".into())))); }
}
fn io_any(e: std::io::Error) -> p13n::anyhow::Error { e.into() }
trait IoDyn { fn io_dyn(&self, e: &std::io::Error); }
impl IoDyn for p13n::serde_json::Value {
    #[inline(never)]
    fn io_dyn(&self, e: &std::io::Error) { bb(e as &dyn std::error::Error); }
}
