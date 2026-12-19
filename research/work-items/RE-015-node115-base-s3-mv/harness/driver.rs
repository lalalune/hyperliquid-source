use node115_base::curl::{Body, Request};
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
enum Four {
    A,
    B,
    C,
    D,
}
struct Empty;
impl Body for Empty {
    #[track_caller]
    #[inline(never)]
    fn write(&self, path: &str) -> anyhow::Result<()> {
        black_box((self, path, std::panic::Location::caller()));
        if black_box(false) {
            panic!()
        }
        black_box(Ok(()))
    }
}
impl Body for Four {
    #[track_caller]
    #[inline(never)]
    fn write(&self, path: &str) -> anyhow::Result<()> {
        black_box((self, path, std::panic::Location::caller()));
        if black_box(false) {
            panic!()
        }
        black_box(Ok(()))
    }
}
use backend::{Temp, consume};
#[inline]
fn get(url: &str, output: Option<&str>) -> anyhow::Result<()> {
    consume(
        Request::<Empty> {
            connect_timeout: Some(5),
            url,
            output,
            body: None,
        }
        .prepare::<Temp>()?,
    )
}
#[inline]
fn post(url: &str, output: Option<&str>, body: Four) -> anyhow::Result<()> {
    let mut r = Request {
        url,
        output,
        body: Some(body),
        connect_timeout: None,
    };
    r.connect_timeout = Some(5);
    consume(r.prepare::<Temp>()?)
}
pub struct Download {
    url: String,
    body: Option<Four>,
}
#[inline(never)]
pub fn download(req: Download, output: Option<&str>) -> anyhow::Result<()> {
    let Download { url, body } = req;
    match body {
        None => get(&url, output),
        Some(body) => post(&url, output, body),
    }
    .map_err(|err| anyhow::anyhow!("failed to download: {err}"))
}
fn main() {
    black_box(anyhow::__private::format_err as *const ());
    black_box(Four::write as *const ());
    black_box(Empty::write as *const ());
    black_box(Request::<Four>::prepare::<Temp> as *const ());
    black_box(Request::<Empty>::prepare::<Temp> as *const ());
    black_box(download as *const ());
    black_box(node115_base::shell::s3_mv as *const ());
}
