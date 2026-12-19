pub struct Guard;
impl Drop for Guard {
    fn drop(&mut self) {
        let _ = std::io::Write::write_fmt(&mut std::io::stderr(), format_args!("fatal runtime error: thread local panicked on drop, aborting\n"));
        std::process::abort()
    }
}
pub fn run(f: fn()) {
    let g = Guard;
    f();
    core::mem::forget(g);
}
pub fn other(a: std::io::Error, b: std::io::Error, c: std::io::Error) -> usize {
    let n = a.kind() as usize + b.kind() as usize + c.kind() as usize;
    drop(a); drop(b); drop(c);
    n
}
pub fn other2(a: std::io::Error, b: std::io::Error) -> usize { let n = a.raw_os_error().unwrap_or(0) as usize; drop(b); drop(a); n }
