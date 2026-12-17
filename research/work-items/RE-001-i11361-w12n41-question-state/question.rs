// SPDX-License-Identifier: MIT
// Independent reconstruction of #115 0x2f162c0's valid enum-to-JSON semantics.
use std::io::{self, BufRead};
#[derive(Clone, Copy, Debug)]
pub enum QuestionState { Active(u64), Settled(u64) }
impl QuestionState {
    #[inline(never)]
    #[no_mangle]
    pub fn append_json(self, out: &mut Vec<u8>) {
        let (key, value) = match self {
            Self::Active(n) => (b"active".as_slice(), n),
            Self::Settled(n) => (b"settled".as_slice(), n),
        };
        out.extend_from_slice(b"{\"");
        out.extend_from_slice(key);
        out.extend_from_slice(b"\":");
        out.extend_from_slice(value.to_string().as_bytes());
        out.push(b'}');
    }
}
fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let v: Vec<_> = line.split_whitespace().collect();
        let tag: u32 = v[0].parse().unwrap();
        let n: u64 = v[1].parse().unwrap();
        let cap: usize = v[2].parse().unwrap();
        let prefix = if v[3] == "-" { "" } else { v[3] };
        let state = match tag { 0 => QuestionState::Active(n), 1 => QuestionState::Settled(n), _ => { println!("INVALID"); continue; } };
        let mut out = Vec::with_capacity(cap.max(prefix.len()));
        out.extend_from_slice(prefix.as_bytes());
        state.append_json(&mut out);
        println!("{}", String::from_utf8(out).unwrap());
    }
}
#[cfg(test)] mod tests {
    use super::*;
    #[test] fn append_preserves_prefix() { let mut b=b"prefix".to_vec(); QuestionState::Active(0).append_json(&mut b); assert_eq!(b,b"prefix{\"active\":0}"); }
    #[test] fn unsigned_max() { let mut b=Vec::new(); QuestionState::Settled(u64::MAX).append_json(&mut b); assert_eq!(b,b"{\"settled\":18446744073709551615}"); }
}
