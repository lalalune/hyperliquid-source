// SPDX-License-Identifier: MIT
mod sequence;
use sequence::*;
use std::{io::{self,BufRead},cell::RefCell,rc::Rc};
fn main() { for line in io::stdin().lock().lines() { let line=line.unwrap(); let x:Vec<u64>=line.split_whitespace().map(|s|s.parse().unwrap()).collect(); let mut v=vec![[0;9];x[0] as usize]; for i in 0..v.len().min(2) {v[i][0]=x[i+1];} let h=Probe{log:Rc::new(RefCell::new(vec![])),number_tag:x[3],payload:x[4],content_tag:x[5],panic_at:0};let o=decode(&v,&h);println!("{}|{}",o.iter().map(u64::to_string).collect::<Vec<_>>().join(","),h.log.borrow().join(",")); } }
