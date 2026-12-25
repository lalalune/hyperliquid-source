//! Callers that keep every function of the base stand-in out of line. Compiled only, never run.
use base::fu::*;
use std::hint::black_box as b;

#[global_allocator]
static A: jem_shim::JemShim = jem_shim::JemShim;

fn main() {
    let p: String = std::env::args().next().unwrap();
    b(tmp_path(b(&p)));
    b(ensure_dirs(b(&p)).is_ok());
    b(is_file(&p));
    b(is_dir(&p));
    b(mv(b(&p), &p).is_ok());
    b(write_bytes_to_file(b(&[1]), b(&p)).is_ok());
    b(write_bytes_to_file(b(&[2]), &p).is_ok());
    b(touch(b(&p)).is_ok());
    b(touch(&p).is_ok());
    b(copy_dir_with_options(b(&p), &p, b(true)).is_ok());
    b(copy_dir_with_options(&p, b(&p), b(false)).is_ok());
    b(base::shell::searches(b(&p), &p));
    b(base::shell::s3_mv(b(&p), &p).is_ok());
    b(base::shell::s3_mv(&p, b(&p)).is_ok());
    b(base::shell::second_retry(b(p.clone())).is_ok());
}
