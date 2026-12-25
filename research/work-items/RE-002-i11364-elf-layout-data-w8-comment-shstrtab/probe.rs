// Independently authored probe program for the w8 link (MIT). It is never run.
// It only needs the section kinds that node #115 has: an LSDA in the first
// codegen unit (.gcc_except_table), initialized and zeroed thread-locals
// (.tdata/.tbss), and ordinary std output.
use std::cell::Cell;

thread_local! {
    static A: Cell<u64> = const { Cell::new(7) };
    static B: Cell<u64> = const { Cell::new(0) };
}

struct Guard(Vec<u8>);

impl Drop for Guard {
    fn drop(&mut self) {
        println!("{}", self.0.len());
    }
}

#[inline(never)]
fn guarded(n: usize) -> usize {
    let g = Guard(vec![1; n]);
    if n == 3 {
        panic!("probe");
    }
    g.0.len()
}

fn main() {
    let n = std::env::args().count();
    A.with(|a| a.set(a.get() + n as u64));
    B.with(|b| b.set(n as u64));
    println!("{}", guarded(n) + A.with(|a| a.get()) as usize + B.with(|b| b.get()) as usize);
}
