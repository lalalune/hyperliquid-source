mod lib;
fn main() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let x: &'static std::sync::atomic::AtomicU64 = Box::leak(Box::new(std::sync::atomic::AtomicU64::new(0)));
    let o = std::sync::Arc::new(lib::Ctx { pad: [0; 38], lock: lib::Lock(std::sync::Mutex::new(0)), v: vec![] });
    lib::spawn_all(&rt, x, lib::Request::Skip, o);
}
