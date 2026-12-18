mod implementation;
use implementation::{RawToken,raw_words};
use std::io::{self,BufRead};
fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    assert_eq!(std::mem::size_of::<RawToken>(),40);
    assert_eq!(std::mem::align_of::<RawToken>(),8);
    for line in io::stdin().lock().lines() {
        let line=line.unwrap(); let mut fields=line.split_whitespace();
        let tag:u8=fields.next().unwrap().parse().unwrap();
        let prefix:usize=fields.next().unwrap().parse().unwrap();
        let spare:usize=fields.next().unwrap().parse().unwrap();
        let poison:u8=fields.next().unwrap().parse().unwrap();
        let hex=fields.next().unwrap();
        let payload:Vec<u8>=if hex=="-" {vec![]} else {(0..hex.len()).step_by(2).map(|i|u8::from_str_radix(&hex[i..i+2],16).unwrap()).collect()};
        let saved=payload.clone();
        #[repr(C)] struct Guard {before:u64, token:RawToken, after:u64}
        let mut g=Guard {before:0xaabbccddeeff0011, token:RawToken([poison;40]),after:0x1020304050607080};
        g.token.0[0]=tag;
        match tag {
            0 => g.token.0[1..21].copy_from_slice(&payload),
            1|2|6 => {
                g.token.0[8..16].copy_from_slice(&(payload.capacity() as u64).to_le_bytes());
                g.token.0[16..24].copy_from_slice(&(payload.as_ptr() as u64).to_le_bytes());
                g.token.0[24..32].copy_from_slice(&(payload.len() as u64).to_le_bytes());
            }
            3|4 => g.token.0[8..40].copy_from_slice(&payload),
            5 => g.token.0[1]=payload[0],
            _=>(),
        }
        let original=g.token.0;
        let mut out=Vec::with_capacity(prefix+spare);
        for i in 0..prefix {out.push([0xc0+i as u8;32]);}
        // This pinned compiler's actual Vec ABI must agree with the native
        // writer's capacity/pointer/length observations before invoking it.
        let raw=unsafe{std::slice::from_raw_parts((&out as *const Vec<[u8;32]>).cast::<usize>(),3)};
        assert_eq!(raw,[out.capacity(),out.as_ptr() as usize,out.len()]);
        let result=std::panic::catch_unwind(std::panic::AssertUnwindSafe(||unsafe{raw_words(&mut out,&g.token)}));
        assert_eq!(g.before,0xaabbccddeeff0011);assert_eq!(g.after,0x1020304050607080);
        assert_eq!(g.token.0,original);assert_eq!(payload,saved);
        print!("{} ",if result.is_ok(){"ok"}else{"panic"});
        for word in out {for b in word {print!("{b:02x}");}}
        println!();
    }
}
