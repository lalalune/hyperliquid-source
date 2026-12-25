//! Bytecode::default and Bytecode::new_legacy of revm-bytecode, which build the shared default bytecode once.
use revm_bytecode::Bytecode;

pub fn run() {
    let raw = std::env::args().next().unwrap().into_bytes();
    let a = Bytecode::new_legacy(raw.into());
    println!("{}", a.len());
    println!("{}", Bytecode::default() == a);
    println!("{:?}", a);
}
