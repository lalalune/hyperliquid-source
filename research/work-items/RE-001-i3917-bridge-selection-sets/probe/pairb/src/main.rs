// Program that links the pairl collect (MIT). Nothing here is run.
use std::hint::black_box;
fn main() {
    support::touch();
    black_box(pairl::pr_a(pairl::mk()));
    pairl::srt(black_box(&mut Vec::new()));
}
