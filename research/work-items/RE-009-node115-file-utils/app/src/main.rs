#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use base::fu::*;
use std::hint::black_box as b;

fn main() {
    let p: String = std::env::args().next().unwrap();
    b(file_n_lines(&p).is_ok());
    b(file_n_lines(b(&p)).is_ok());
    b(find(&p));
    b(find(b(&p)));
    b(remove_file_if_exists(&p).is_ok());
    b(remove_file_if_exists(b(&p)).is_ok());
    b(tmp_path(&p));
    b(tmp_path(b(&p)));
    b(base::reads::acks(&p).is_ok());
    b(base::reads::acks(b(&p)).is_ok());
    b(base::reads::contracts(&p).is_ok());
    b(base::reads::contracts(b(&p)).is_ok());
    b(base::others::rename_quiet(&p, b(&p)));
    b(base::others::set_quiet(&p));
    b(file_len(&p));
    b(read_file_to_bytes(&p).is_ok());
    b(read_file_to_string(&p).is_ok());
    b(ensure_dirs(&p).is_ok());
    b(is_file(&p));
    b(is_dir(&p));
}
