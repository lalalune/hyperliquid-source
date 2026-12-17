// SPDX-License-Identifier: MIT
mod helper;
use std::io::{self, BufRead};
use std::sync::Mutex;
static TRACE: Mutex<Vec<(u64,u64,u32)>> = Mutex::new(Vec::new());
#[unsafe(no_mangle)]
pub extern "C" fn release_block(pointer:u64, bytes:u64, alignment_class:u32) {
    TRACE.lock().unwrap().push((pointer,bytes,alignment_class));
}
fn main() {
    for line in io::stdin().lock().lines() {
        let a:Vec<u64> = line.unwrap().split_whitespace().map(|s|s.parse().unwrap()).collect();
        assert_eq!(a.len(),12);
        unsafe { helper::connector_cleanup(a.as_ptr()) };
        let mut trace=TRACE.lock().unwrap();
        println!("{}",trace.iter().map(|(p,n,c)|format!("{p},{n},{c}")).collect::<Vec<_>>().join(";"));
        trace.clear();
    }
}
