#![forbid(unsafe_code)]
use std::num::NonZeroU32;
use std::sync::Arc;
use ext::{InnerA, InnerB, InnerC, RollingOut, make_rolling};

pub struct Arg1 {
    pub a: Arc<InnerA>,
    pub b: Arc<InnerB>,
    pub extra: [u64; 3],
}

impl Drop for Arg1 {
    #[inline(never)]
    fn drop(&mut self) {
        std::hint::black_box(&mut *self);
        if self.extra[0] == 12345 {
            panic!();
        }
    }
}

pub enum Tag20 {
    Addr([u8; 20]),
    Other([u64; 2]),
}

pub struct Middle {
    pub tag20: Tag20,
    pub timeout: f64,
    pub opt12: Option<(NonZeroU32, u32, u32)>,
}

pub struct Sub64 {
    pub middle: Middle,
    pub arc_b: Arc<InnerB>,
    pub arc_c: Arc<InnerC>,
}

pub struct ExecSender {
    pub arg1: Arg1,
    pub pair_a: u64,
    pub pair_b: u64,
    pub rolling: RollingOut,
    pub arc_a: Arc<InnerA>,
    pub sub: Sub64,
}

#[inline(never)]
pub fn new_execution_sender(
    arg1: Arg1,
    pair_a: u64,
    pair_b: u64,
    arc_a: Arc<InnerA>,
    addr: [u8; 20],
    arc_b: Arc<InnerB>,
    arc_c: Arc<InnerC>,
) -> ExecSender {
    let rolling = make_rolling(false, "execution_sender", 0.01);
    ExecSender {
        arg1,
        pair_a,
        pair_b,
        rolling,
        arc_a,
        sub: Sub64 {
            middle: Middle {
                tag20: Tag20::Addr(addr),
                timeout: 30.0,
                opt12: None,
            },
            arc_b,
            arc_c,
        },
    }
}

fn main() {
    let f: fn(Arg1, u64, u64, Arc<InnerA>, [u8; 20], Arc<InnerB>, Arc<InnerC>) -> ExecSender =
        new_execution_sender;
    std::hint::black_box(f);
    let a = Arc::new(InnerA([0; 64]));
    let b = Arc::new(InnerB([0; 64]));
    let c = Arc::new(InnerC([0; 64]));
    ext::force_got(a.clone(), b.clone(), c.clone());
    let s = std::hint::black_box(new_execution_sender(
        Arg1 { a: a.clone(), b: b.clone(), extra: [1; 3] },
        std::hint::black_box(2),
        std::hint::black_box(3),
        a,
        [0; 20],
        b,
        c,
    ));
    std::hint::black_box(s);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constructs_execution_sender_with_expected_layout() {
        assert_eq!(std::mem::size_of::<ExecSender>(), 0x2e0);
        assert_eq!(std::mem::offset_of!(ExecSender, rolling), 0x000);
        assert_eq!(std::mem::offset_of!(ExecSender, sub), 0x260);
        assert_eq!(std::mem::offset_of!(ExecSender, arg1), 0x2a0);
        assert_eq!(std::mem::offset_of!(ExecSender, arc_a), 0x2c8);
        assert_eq!(std::mem::offset_of!(ExecSender, pair_a), 0x2d0);
        assert_eq!(std::mem::offset_of!(ExecSender, pair_b), 0x2d8);
        let a = Arc::new(InnerA([0; 64]));
        let b = Arc::new(InnerB([0; 64]));
        let c = Arc::new(InnerC([0; 64]));
        let s = new_execution_sender(
            Arg1 { a: a.clone(), b: b.clone(), extra: [0; 3] },
            11,
            22,
            a,
            [7u8; 20],
            b,
            c,
        );
        assert_eq!(s.rolling.name, "execution_sender");
        assert_eq!(s.sub.middle.timeout, 30.0);
        assert!(s.sub.middle.opt12.is_none());
        assert_eq!(s.pair_a, 11);
        assert_eq!(s.pair_b, 22);
    }
}
