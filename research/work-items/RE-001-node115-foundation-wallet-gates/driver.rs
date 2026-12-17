use backend::{Output, Sink};
use std::hint::black_box;
use std::sync::OnceLock;

#[repr(C)]
#[derive(Default)]
pub struct Context {
    pub first: u64,
    pub second: u64,
    pub field: u64,
    pub flags: u8,
    pub rest: [u8; 20],
}

#[repr(u16)]
pub enum Failure {
    Flag = 0x93,
    Blocked = 0x15,
    Field = 0x60,
    First = 0x90,
    // Storage for other, unmodelled error payloads.
    Opaque([u64; 14]) = 0x10,
}
static ON_FAILURE: OnceLock<fn(&mut Failure)> = OnceLock::new();
impl Drop for Failure {
    fn drop(&mut self) {
        dispose_failure(self)
    }
}
#[inline(never)]
fn dispose_failure(e: &mut Failure) {
    if let Some(f) = black_box(&ON_FAILURE).get() {
        f(e)
    }
}

macro_rules! gate {
    ($module:ident $(, #[$attr:meta])?) => {
        mod $module {
            use super::*;
            use wallet::$module::{Payload,apply};
            $(#[$attr])?
            fn check(p:&Payload, flag:u8, c:&Context) -> Result<(),Failure> {
                if flag != p.flag {return Err(Failure::Flag)}
                if c.flags & 1 != 0 {return Err(Failure::Blocked)}
                let field = p.field;
                if c.field != field {return Err(Failure::Field)}
                if c.first != 0 {return Err(Failure::First)}
                Ok(())
            }
            #[inline(never)]
            pub fn run(p:&Payload, flag:u8, c:&Context, sink:&Sink) -> Option<Output> {
                if let Err(_) = check(p,flag,c) {return None}
                Some(apply(p,sink))
            }
        }
    };
}
gate!(id87);
gate!(id91);
gate!(ida3);
gate!(ida8);
gate!(idae);
gate!(idb6);
gate!(idb7);
gate!(idb8);
gate!(idb9);
gate!(idbb);
gate!(idbc);
gate!(idc3);
gate!(idc4);
gate!(idc5);
gate!(idcb);
gate!(idcf);
gate!(idd1, #[inline(always)]);
gate!(idd2);
gate!(idd3);
gate!(iddb);
fn main() {
    std::hint::black_box(idba::run as fn(&u64, u8, &Context, &Sink) -> Option<Output>);
    if let Some(sink) = black_box(&SINK).get() {
        std::hint::black_box(run(
            &std::hint::black_box(0),
            std::hint::black_box(1),
            std::hint::black_box(&Context::default()),
            sink,
        ));
    }
    std::hint::black_box(
        id87::run as fn(&wallet::id87::Payload, u8, &Context, &Sink) -> Option<Output>,
    );
    std::hint::black_box(
        id91::run as fn(&wallet::id91::Payload, u8, &Context, &Sink) -> Option<Output>,
    );
    std::hint::black_box(
        ida3::run as fn(&wallet::ida3::Payload, u8, &Context, &Sink) -> Option<Output>,
    );
    std::hint::black_box(
        ida8::run as fn(&wallet::ida8::Payload, u8, &Context, &Sink) -> Option<Output>,
    );
    std::hint::black_box(
        idae::run as fn(&wallet::idae::Payload, u8, &Context, &Sink) -> Option<Output>,
    );
    std::hint::black_box(
        idb6::run as fn(&wallet::idb6::Payload, u8, &Context, &Sink) -> Option<Output>,
    );
    std::hint::black_box(
        idb7::run as fn(&wallet::idb7::Payload, u8, &Context, &Sink) -> Option<Output>,
    );
    std::hint::black_box(
        idb8::run as fn(&wallet::idb8::Payload, u8, &Context, &Sink) -> Option<Output>,
    );
    std::hint::black_box(
        idb9::run as fn(&wallet::idb9::Payload, u8, &Context, &Sink) -> Option<Output>,
    );
    std::hint::black_box(
        idbb::run as fn(&wallet::idbb::Payload, u8, &Context, &Sink) -> Option<Output>,
    );
    std::hint::black_box(
        idbc::run as fn(&wallet::idbc::Payload, u8, &Context, &Sink) -> Option<Output>,
    );
    std::hint::black_box(
        idc3::run as fn(&wallet::idc3::Payload, u8, &Context, &Sink) -> Option<Output>,
    );
    std::hint::black_box(
        idc4::run as fn(&wallet::idc4::Payload, u8, &Context, &Sink) -> Option<Output>,
    );
    std::hint::black_box(
        idc5::run as fn(&wallet::idc5::Payload, u8, &Context, &Sink) -> Option<Output>,
    );
    std::hint::black_box(
        idcb::run as fn(&wallet::idcb::Payload, u8, &Context, &Sink) -> Option<Output>,
    );
    std::hint::black_box(
        idcf::run as fn(&wallet::idcf::Payload, u8, &Context, &Sink) -> Option<Output>,
    );
    std::hint::black_box(
        idd1::run as fn(&wallet::idd1::Payload, u8, &Context, &Sink) -> Option<Output>,
    );
    std::hint::black_box(
        idd2::run as fn(&wallet::idd2::Payload, u8, &Context, &Sink) -> Option<Output>,
    );
    std::hint::black_box(
        idd3::run as fn(&wallet::idd3::Payload, u8, &Context, &Sink) -> Option<Output>,
    );
    std::hint::black_box(
        iddb::run as fn(&wallet::iddb::Payload, u8, &Context, &Sink) -> Option<Output>,
    );
}

mod idba {
    use super::*;
    use wallet::idba::{Payload, apply};
    pub static PROJECT: OnceLock<fn(&u64, u8, &Context) -> Payload> = OnceLock::new();
    #[inline(never)]
    fn project(a: &u64, flag: u8, c: &Context) -> Payload {
        black_box(&PROJECT).get().unwrap()(a, flag, c)
    }
    fn check(p: &Payload, flag: u8, c: &Context) -> Result<(), Failure> {
        if flag != p.flag {
            return Err(Failure::Flag);
        }
        if c.field != p.field {
            return Err(Failure::Field);
        }
        Ok(())
    }
    #[inline(never)]
    pub fn run(a: &u64, flag: u8, c: &Context, sink: &Sink) -> Option<Output> {
        let p = project(a, flag, c);
        if let Err(_) = check(&p, flag, c) {
            return None;
        }
        Some(apply(&p, sink))
    }
}

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use wallet::fallback::{Temp, apply};
static SINK: OnceLock<Sink> = OnceLock::new();
static INPUT: OnceLock<fn(&u64, u8, &Context) -> Temp> = OnceLock::new();
#[inline(never)]
fn input(a: &u64, f: u8, c: &Context) -> Temp {
    black_box(&INPUT).get().unwrap()(a, f, c)
}
#[inline(never)]
fn run(a: &u64, f: u8, c: &Context, x: &Sink) -> Output {
    let p = &input(a, f, c);
    apply(p, x)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::panic::catch_unwind;
    use wallet::Inner;
    thread_local! {
        static FAILURE: Cell<u16> = const { Cell::new(0) };
        static PHASE: Cell<u8> = const { Cell::new(0) };
    }
    fn watch(e: &mut Failure) {
        FAILURE.set(match e {
            Failure::Flag => 0x93,
            Failure::Blocked => 0x15,
            Failure::Field => 0x60,
            Failure::First => 0x90,
            _ => unreachable!(),
        });
    }
    fn produce(flag: u8) -> wallet::Block {
        assert_eq!(PHASE.replace(1), 0);
        if flag == 0xff {
            Err(Inner([5; 3]))
        } else {
            Ok(std::array::from_fn(|i| i as u8))
        }
    }
    fn echo(data: [u8; 32]) -> Output {
        assert_eq!(PHASE.replace(2), 1);
        assert_eq!(data, std::array::from_fn(|i| i as u8));
        Output([u64::MAX; 8], 31)
    }
    fn dispose(e: &mut Inner) {
        assert_eq!(e.0, [5; 3]);
        assert_eq!(PHASE.replace(3), 1);
    }
    fn observe() {
        ON_FAILURE.get_or_init(|| watch);
        wallet::ON_DROP.get_or_init(|| dispose);
        PHASE.set(0);
        FAILURE.set(0);
    }
    macro_rules! example {
        ($module:ident) => {
            #[test]
            fn $module() {
                use wallet::$module::{PRODUCE, Payload};
                observe();
                PRODUCE.set(|p| produce(p.flag)).unwrap();
                let mut p = Payload::default();
                p.field = u64::MAX;
                p.flag = 3;
                for mask in 0..16 {
                    let c = Context {
                        first: if mask & 8 != 0 { 1 << 63 } else { 0 },
                        second: u64::MAX,
                        field: if mask & 4 != 0 {
                            u64::MAX >> 1
                        } else {
                            u64::MAX
                        },
                        flags: if mask & 2 != 0 { 0xff } else { 0xfe },
                        rest: [0xff; 20],
                    };
                    let result =
                        $module::run(&p, if mask & 1 != 0 { 2 } else { 3 }, &c, &Sink(echo));
                    if mask == 0 {
                        assert_eq!(result, Some(Output([u64::MAX; 8], 31)));
                        assert_eq!(PHASE.replace(0), 2);
                    } else {
                        assert_eq!(result, None);
                        assert_eq!(
                            FAILURE.replace(0),
                            [0x93, 0x15, 0x60, 0x90][(mask as u32).trailing_zeros() as usize]
                        );
                        assert_eq!(PHASE.get(), 0);
                    }
                }
                p.flag = 0xff;
                let c = Context {
                    field: p.field,
                    ..Context::default()
                };
                assert!(catch_unwind(|| $module::run(&p, 0xff, &c, &Sink(echo))).is_err());
                assert_eq!(PHASE.get(), 3);
            }
        };
    }
    example!(id87);
    example!(id91);
    example!(ida3);
    example!(ida8);
    example!(idae);
    example!(idb6);
    example!(idb7);
    example!(idb8);
    example!(idb9);
    example!(idbb);
    example!(idbc);
    example!(idc3);
    example!(idc4);
    example!(idc5);
    example!(idcb);
    example!(idcf);
    example!(idd1);
    example!(idd2);
    example!(idd3);
    example!(iddb);

    #[test]
    fn projected() {
        observe();
        use wallet::idba::{PRODUCE, Payload};
        idba::PROJECT
            .set(|a, f, c| {
                let mut p = Payload::default();
                p.flag = f ^ (*a & 1) as u8;
                p.field = c.field ^ (*a & 2);
                p
            })
            .unwrap();
        PRODUCE.set(|p| produce(p.flag)).unwrap();
        let c = Context {
            first: 1,
            flags: 1,
            ..Context::default()
        };
        for (a, error) in [(3, 0x93), (1, 0x93), (2, 0x60)] {
            assert_eq!(idba::run(&a, 3, &c, &Sink(echo)), None);
            assert_eq!(FAILURE.replace(0), error);
            assert_eq!(PHASE.get(), 0);
        }
        assert_eq!(
            idba::run(&0, 3, &c, &Sink(echo)),
            Some(Output([u64::MAX; 8], 31))
        );
        assert_eq!(PHASE.replace(0), 2);
        assert!(catch_unwind(|| idba::run(&0, 0xff, &c, &Sink(echo))).is_err());
        assert_eq!(PHASE.get(), 3);
    }
    #[test]
    fn temporary() {
        observe();
        assert_eq!(size_of::<Temp>(), 88);
        assert_eq!(size_of::<Failure>(), 120);
        assert_eq!(size_of::<Option<Output>>(), 80);
        INPUT
            .set(|a, f, c| {
                assert_eq!((*a, c.field), (7, 8));
                Temp {
                    tag: vec![if f == 3 { b'a' } else { b'b' }],
                    block: [f; 32],
                    domain: 1337,
                    zeros: [0; 24],
                }
            })
            .unwrap();
        wallet::fallback::PRODUCE
            .set(|p| produce(p.block[0]))
            .unwrap();
        let c = Context {
            field: 8,
            ..Context::default()
        };
        assert_eq!(run(&7, 3, &c, &Sink(echo)), Output([u64::MAX; 8], 31));
        assert_eq!(PHASE.replace(0), 2);
        assert!(catch_unwind(|| run(&7, 0xff, &c, &Sink(echo))).is_err());
        assert_eq!(PHASE.replace(0), 3);
        assert!(catch_unwind(|| run(&7, 2, &c, &Sink(|_| panic!()))).is_err());
        assert_eq!(PHASE.get(), 1);
    }
}
