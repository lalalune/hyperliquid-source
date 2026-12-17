//! Uses of std code that #115 also contains. A library crate, so its thread locals are position independent.
use std::{cell::RefCell, collections::HashMap, hint::black_box, process::{Command, ExitStatus}};

thread_local! {
    static TABLE: RefCell<HashMap<String, String>> = RefCell::new(HashMap::new());
}
#[inline(never)]
fn insert(k: String, v: String) -> Option<String> { TABLE.with(|t| t.borrow_mut().insert(k, v)) }
#[inline(never)]
fn held(s: &str) -> usize { TABLE.with(|t| t.borrow().get(s).map_or(0, |v| v.len())) }

pub fn run() {
    let name = std::env::args().next().unwrap();
    unsafe { std::env::set_var(&name, &name) };
    let status: ExitStatus = Command::new(&name).status().unwrap();
    println!("{status:?} {status}");
    println!("{:?}", Command::new(&name).output());
    println!("{:?} {}", insert(name.clone(), name.clone()), held(&name));
    black_box(&name);
}
