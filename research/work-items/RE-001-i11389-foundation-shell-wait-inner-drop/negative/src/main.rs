use tokio::fs::*;
use tikv_jemallocator::Jemalloc;
#[global_allocator]
static G: Jemalloc = Jemalloc;
#[inline(never)]
async fn f0_0(s: &str) -> usize { let r = tokio::fs::metadata(s).await; std::hint::black_box(&r); r.is_ok() as usize }
#[inline(never)]
async fn f0_1(s: &std::path::PathBuf) -> usize { let r = tokio::fs::metadata(s).await; std::hint::black_box(&r); r.is_ok() as usize }
#[inline(never)]
async fn f0_2(s: &String) -> usize { let r = tokio::fs::metadata(s).await; std::hint::black_box(&r); r.is_ok() as usize }
#[inline(never)]
async fn f1_0(s: &str) -> usize { let r = tokio::fs::read(s).await; std::hint::black_box(&r); r.is_ok() as usize }
#[inline(never)]
async fn f1_1(s: &std::path::PathBuf) -> usize { let r = tokio::fs::read(s).await; std::hint::black_box(&r); r.is_ok() as usize }
#[inline(never)]
async fn f1_2(s: &String) -> usize { let r = tokio::fs::read(s).await; std::hint::black_box(&r); r.is_ok() as usize }
#[inline(never)]
async fn f2_0(s: &str) -> usize { let r = tokio::fs::read_to_string(s).await; std::hint::black_box(&r); r.is_ok() as usize }
#[inline(never)]
async fn f2_1(s: &std::path::PathBuf) -> usize { let r = tokio::fs::read_to_string(s).await; std::hint::black_box(&r); r.is_ok() as usize }
#[inline(never)]
async fn f2_2(s: &String) -> usize { let r = tokio::fs::read_to_string(s).await; std::hint::black_box(&r); r.is_ok() as usize }
#[inline(never)]
async fn f3_0(s: &str) -> usize { let r = tokio::fs::read_dir(s).await; std::hint::black_box(&r); r.is_ok() as usize }
#[inline(never)]
async fn f3_1(s: &std::path::PathBuf) -> usize { let r = tokio::fs::read_dir(s).await; std::hint::black_box(&r); r.is_ok() as usize }
#[inline(never)]
async fn f3_2(s: &String) -> usize { let r = tokio::fs::read_dir(s).await; std::hint::black_box(&r); r.is_ok() as usize }
#[inline(never)]
async fn f4_0(s: &str) -> usize { let r = tokio::fs::canonicalize(s).await; std::hint::black_box(&r); r.is_ok() as usize }
#[inline(never)]
async fn f4_1(s: &std::path::PathBuf) -> usize { let r = tokio::fs::canonicalize(s).await; std::hint::black_box(&r); r.is_ok() as usize }
#[inline(never)]
async fn f4_2(s: &String) -> usize { let r = tokio::fs::canonicalize(s).await; std::hint::black_box(&r); r.is_ok() as usize }
#[inline(never)]
async fn f5_0(s: &str) -> usize { let r = tokio::fs::read_link(s).await; std::hint::black_box(&r); r.is_ok() as usize }
#[inline(never)]
async fn f5_1(s: &std::path::PathBuf) -> usize { let r = tokio::fs::read_link(s).await; std::hint::black_box(&r); r.is_ok() as usize }
#[inline(never)]
async fn f5_2(s: &String) -> usize { let r = tokio::fs::read_link(s).await; std::hint::black_box(&r); r.is_ok() as usize }
#[inline(never)]
async fn f6_0(s: &str) -> usize { let r = tokio::fs::symlink_metadata(s).await; std::hint::black_box(&r); r.is_ok() as usize }
#[inline(never)]
async fn f6_1(s: &std::path::PathBuf) -> usize { let r = tokio::fs::symlink_metadata(s).await; std::hint::black_box(&r); r.is_ok() as usize }
#[inline(never)]
async fn f6_2(s: &String) -> usize { let r = tokio::fs::symlink_metadata(s).await; std::hint::black_box(&r); r.is_ok() as usize }
#[inline(never)]
async fn f7_0(s: &str) -> usize { let r = tokio::fs::try_exists(s).await; std::hint::black_box(&r); r.is_ok() as usize }
#[inline(never)]
async fn f7_1(s: &std::path::PathBuf) -> usize { let r = tokio::fs::try_exists(s).await; std::hint::black_box(&r); r.is_ok() as usize }
#[inline(never)]
async fn f7_2(s: &String) -> usize { let r = tokio::fs::try_exists(s).await; std::hint::black_box(&r); r.is_ok() as usize }
#[inline(never)]
async fn f8_0(s: &str) -> usize { let r = tokio::fs::create_dir_all(s).await; std::hint::black_box(&r); r.is_ok() as usize }
#[inline(never)]
async fn f8_1(s: &std::path::PathBuf) -> usize { let r = tokio::fs::create_dir_all(s).await; std::hint::black_box(&r); r.is_ok() as usize }
#[inline(never)]
async fn f8_2(s: &String) -> usize { let r = tokio::fs::create_dir_all(s).await; std::hint::black_box(&r); r.is_ok() as usize }
#[inline(never)]
async fn f9_0(s: &str) -> usize { let r = tokio::fs::create_dir(s).await; std::hint::black_box(&r); r.is_ok() as usize }
#[inline(never)]
async fn f9_1(s: &std::path::PathBuf) -> usize { let r = tokio::fs::create_dir(s).await; std::hint::black_box(&r); r.is_ok() as usize }
#[inline(never)]
async fn f9_2(s: &String) -> usize { let r = tokio::fs::create_dir(s).await; std::hint::black_box(&r); r.is_ok() as usize }
#[inline(never)]
async fn f10_0(s: &str) -> usize { let r = tokio::fs::remove_file(s).await; std::hint::black_box(&r); r.is_ok() as usize }
#[inline(never)]
async fn f10_1(s: &std::path::PathBuf) -> usize { let r = tokio::fs::remove_file(s).await; std::hint::black_box(&r); r.is_ok() as usize }
#[inline(never)]
async fn f10_2(s: &String) -> usize { let r = tokio::fs::remove_file(s).await; std::hint::black_box(&r); r.is_ok() as usize }
#[inline(never)]
async fn f11_0(s: &str) -> usize { let r = tokio::fs::remove_dir(s).await; std::hint::black_box(&r); r.is_ok() as usize }
#[inline(never)]
async fn f11_1(s: &std::path::PathBuf) -> usize { let r = tokio::fs::remove_dir(s).await; std::hint::black_box(&r); r.is_ok() as usize }
#[inline(never)]
async fn f11_2(s: &String) -> usize { let r = tokio::fs::remove_dir(s).await; std::hint::black_box(&r); r.is_ok() as usize }
#[inline(never)]
async fn f12_0(s: &str) -> usize { let r = tokio::fs::remove_dir_all(s).await; std::hint::black_box(&r); r.is_ok() as usize }
#[inline(never)]
async fn f12_1(s: &std::path::PathBuf) -> usize { let r = tokio::fs::remove_dir_all(s).await; std::hint::black_box(&r); r.is_ok() as usize }
#[inline(never)]
async fn f12_2(s: &String) -> usize { let r = tokio::fs::remove_dir_all(s).await; std::hint::black_box(&r); r.is_ok() as usize }
#[inline(never)]
async fn f13_0(s: &str) -> usize { let r = tokio::fs::File::open(s).await; std::hint::black_box(&r); r.is_ok() as usize }
#[inline(never)]
async fn f13_1(s: &std::path::PathBuf) -> usize { let r = tokio::fs::File::open(s).await; std::hint::black_box(&r); r.is_ok() as usize }
#[inline(never)]
async fn f13_2(s: &String) -> usize { let r = tokio::fs::File::open(s).await; std::hint::black_box(&r); r.is_ok() as usize }
#[inline(never)]
async fn f14_0(s: &str) -> usize { let r = tokio::fs::File::create(s).await; std::hint::black_box(&r); r.is_ok() as usize }
#[inline(never)]
async fn f14_1(s: &std::path::PathBuf) -> usize { let r = tokio::fs::File::create(s).await; std::hint::black_box(&r); r.is_ok() as usize }
#[inline(never)]
async fn f14_2(s: &String) -> usize { let r = tokio::fs::File::create(s).await; std::hint::black_box(&r); r.is_ok() as usize }
#[inline(never)]
async fn f15_0(s: &str) -> usize { let r = tokio::fs::OpenOptions::new().read(true).open(s).await; std::hint::black_box(&r); r.is_ok() as usize }
#[inline(never)]
async fn f15_1(s: &std::path::PathBuf) -> usize { let r = tokio::fs::OpenOptions::new().read(true).open(s).await; std::hint::black_box(&r); r.is_ok() as usize }
#[inline(never)]
async fn f15_2(s: &String) -> usize { let r = tokio::fs::OpenOptions::new().read(true).open(s).await; std::hint::black_box(&r); r.is_ok() as usize }
#[inline(never)]
async fn f16_0(s: &str) -> usize { let r = tokio::fs::write(s, b"x").await; std::hint::black_box(&r); r.is_ok() as usize }
#[inline(never)]
async fn f16_1(s: &std::path::PathBuf) -> usize { let r = tokio::fs::write(s, b"x").await; std::hint::black_box(&r); r.is_ok() as usize }
#[inline(never)]
async fn f16_2(s: &String) -> usize { let r = tokio::fs::write(s, b"x").await; std::hint::black_box(&r); r.is_ok() as usize }
#[inline(never)]
async fn f17_0(s: &str) -> usize { let r = tokio::fs::write(s, vec![1u8]).await; std::hint::black_box(&r); r.is_ok() as usize }
#[inline(never)]
async fn f17_1(s: &std::path::PathBuf) -> usize { let r = tokio::fs::write(s, vec![1u8]).await; std::hint::black_box(&r); r.is_ok() as usize }
#[inline(never)]
async fn f17_2(s: &String) -> usize { let r = tokio::fs::write(s, vec![1u8]).await; std::hint::black_box(&r); r.is_ok() as usize }
#[inline(never)]
async fn f18_0(s: &str) -> usize { let r = tokio::fs::rename(s, "z").await; std::hint::black_box(&r); r.is_ok() as usize }
#[inline(never)]
async fn f18_1(s: &std::path::PathBuf) -> usize { let r = tokio::fs::rename(s, "z").await; std::hint::black_box(&r); r.is_ok() as usize }
#[inline(never)]
async fn f18_2(s: &String) -> usize { let r = tokio::fs::rename(s, "z").await; std::hint::black_box(&r); r.is_ok() as usize }
#[inline(never)]
async fn f19_0(s: &str) -> usize { let r = tokio::fs::copy(s, "z").await; std::hint::black_box(&r); r.is_ok() as usize }
#[inline(never)]
async fn f19_1(s: &std::path::PathBuf) -> usize { let r = tokio::fs::copy(s, "z").await; std::hint::black_box(&r); r.is_ok() as usize }
#[inline(never)]
async fn f19_2(s: &String) -> usize { let r = tokio::fs::copy(s, "z").await; std::hint::black_box(&r); r.is_ok() as usize }
#[inline(never)]
async fn f20_0(s: &str) -> usize { let r = tokio::fs::hard_link(s, "z").await; std::hint::black_box(&r); r.is_ok() as usize }
#[inline(never)]
async fn f20_1(s: &std::path::PathBuf) -> usize { let r = tokio::fs::hard_link(s, "z").await; std::hint::black_box(&r); r.is_ok() as usize }
#[inline(never)]
async fn f20_2(s: &String) -> usize { let r = tokio::fs::hard_link(s, "z").await; std::hint::black_box(&r); r.is_ok() as usize }
fn main() { let rt = tokio::runtime::Runtime::new().unwrap(); let p = std::path::PathBuf::from("x"); let q = String::from("y"); let n = rt.block_on(async { 0  + f0_0("x").await + f0_1(&p).await + f0_2(&q).await + f1_0("x").await + f1_1(&p).await + f1_2(&q).await + f2_0("x").await + f2_1(&p).await + f2_2(&q).await + f3_0("x").await + f3_1(&p).await + f3_2(&q).await + f4_0("x").await + f4_1(&p).await + f4_2(&q).await + f5_0("x").await + f5_1(&p).await + f5_2(&q).await + f6_0("x").await + f6_1(&p).await + f6_2(&q).await + f7_0("x").await + f7_1(&p).await + f7_2(&q).await + f8_0("x").await + f8_1(&p).await + f8_2(&q).await + f9_0("x").await + f9_1(&p).await + f9_2(&q).await + f10_0("x").await + f10_1(&p).await + f10_2(&q).await + f11_0("x").await + f11_1(&p).await + f11_2(&q).await + f12_0("x").await + f12_1(&p).await + f12_2(&q).await + f13_0("x").await + f13_1(&p).await + f13_2(&q).await + f14_0("x").await + f14_1(&p).await + f14_2(&q).await + f15_0("x").await + f15_1(&p).await + f15_2(&q).await + f16_0("x").await + f16_1(&p).await + f16_2(&q).await + f17_0("x").await + f17_1(&p).await + f17_2(&q).await + f18_0("x").await + f18_1(&p).await + f18_2(&q).await + f19_0("x").await + f19_1(&p).await + f19_2(&q).await + f20_0("x").await + f20_1(&p).await + f20_2(&q).await }); std::process::exit(n as i32); }
