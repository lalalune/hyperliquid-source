//! A node 115 exchange collect of Vec<(String, String)> into Result<Vec<u64>, BigErr> through
//! a map closure with four captured references; the closure builds the sides [Yes, No] and calls a
//! fallible registrar. rustc reuses the Vec buffer (alloc::vec::in_place_collect::from_iter_in_place).
//! Registrar bodies are stand-ins: only their signatures reach the compared functions.
#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub struct Ctx { pub x: u64 }

#[derive(Clone, Copy)]
pub struct Address(pub [u8; 20]);

/// 112-byte error; Result<u64, BigErr> keeps its tag in the first u16 (Ok is a niche value).
pub enum BigErr { A([u64; 13]), B(u16, String), C(Box<u64>) }

#[inline(never)]
pub fn register(ctx: &mut Ctx, addr: Address, n: u64, spec: (String, String), sides: [String; 2], px: f64) -> Result<u64, BigErr> {
    if px < 0.0 { return Err(BigErr::B(addr.0[0] as u16, spec.0)); }
    ctx.x += n + sides[0].len() as u64 + spec.1.len() as u64;
    Ok(ctx.x)
}

#[inline(never)]
pub fn register_all(ctx: &mut Ctx, addr: &Address, n: &u64, px: &f64, specs: Vec<(String, String)>) -> Result<Vec<u64>, BigErr> {
    specs.into_iter().map(|s| register(ctx, *addr, *n, s, ["Yes".to_string(), "No".to_string()], *px)).collect()
}

fn main() {
    let mut c = Ctx { x: 1 };
    let v = vec![(String::from("a"), String::from("b"))];
    let r = register_all(&mut c, &Address([0; 20]), &3, &1.0, std::hint::black_box(v));
    println!("{}", r.map(|v| v.len()).unwrap_or(0));
}
