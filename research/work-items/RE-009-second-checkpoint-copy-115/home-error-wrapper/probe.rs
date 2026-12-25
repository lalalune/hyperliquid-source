pub struct Home<'a>(&'a str);

impl std::fmt::Display for Home<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.pad(self.0)
    }
}

#[inline(never)]
fn render(args: std::fmt::Arguments<'_>) -> Box<String> {
    Box::new(args.to_string())
}

#[inline(never)]
#[unsafe(no_mangle)]
pub fn directory_failure(path: &Home<'_>, error: std::io::Error) -> Box<String> {
    render(format_args!("ensure_dirs {}: {error}", *path))
}

#[unsafe(no_mangle)]
pub static RELEASE: unsafe fn(*mut std::io::Error) = std::ptr::drop_in_place;

fn main() {
    std::hint::black_box(render as fn(_) -> _);
    println!(
        "{}",
        directory_failure(&Home("fixture"), std::io::Error::from_raw_os_error(17))
    );
}
