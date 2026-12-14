//! Partition EFG: `Option<std::backtrace::Backtrace>` dropped on an unwinding cleanup edge, as an
//! error constructor does when `Box::new` of its record reaches `handle_alloc_error`, plus a
//! lazily initialised thread_local with a destructor (std's rtabort path writes through
//! `default_write_fmt::<sys::stdio::Stderr>`) next to many `io::Result<()>` drops.
#![forbid(unsafe_code)]

pub mod record {
    use std::backtrace::Backtrace;

    /// Harness record (not a stand-in: functions over it are never census candidates).
    pub struct Rec<E> {
        pub vt: &'static u64,
        pub bt: Option<Backtrace>,
        pub e: E,
    }

    pub static VT: [u64; 4] = [1, 2, 3, 4];

    #[inline(never)]
    pub fn construct<E>(e: E, vt: &'static u64, bt: Option<Backtrace>) -> Box<Rec<E>> {
        Box::new(Rec { vt, bt, e })
    }

    #[inline(never)]
    pub fn with_capture<E>(e: E, bt: Option<Backtrace>) -> Box<Rec<E>> {
        let bt = match bt {
            Some(b) => Some(b),
            None => Some(Backtrace::capture()),
        };
        construct(e, &VT[1], bt)
    }

    #[inline(never)]
    pub fn status<E>(r: &Rec<E>) -> u8 {
        match &r.bt {
            Some(b) => b.status() as u8,
            None => 9,
        }
    }

    pub fn run(n: usize) -> usize {
        let mut t = 0usize;
        let a = construct(n as u8, &VT[0], None);
        t += status(&a) as usize;
        let b = construct(String::from("x"), &VT[1], Some(Backtrace::disabled()));
        t += status(&b) as usize + b.e.len();
        let c = with_capture([n as u64; 3], None);
        t += status(&c) as usize + c.e[0] as usize;
        let d = with_capture((n as u64, 7u64), Some(Backtrace::force_capture()));
        t += status(&d) as usize + d.e.1 as usize;
        let e = construct(std::io::Error::other("e"), &VT[2], None);
        t += status(&e) as usize + e.e.to_string().len();
        let f = with_capture(vec![n as u32], None);
        t += status(&f) as usize + f.e.len();
        let g = construct((), &VT[3], Some(Backtrace::capture()));
        t += status(&g) as usize;
        drop((a, b, c, d, e, f, g));
        t
    }
}

pub mod tl {
    use std::cell::RefCell;
    use std::io::Write;

    thread_local! { static SINK: RefCell<Vec<Vec<u8>>> = RefCell::new(Vec::with_capacity(2)); }

    #[inline(never)]
    pub fn emit(w: &mut dyn Write, s: &str) -> usize {
        let _ = w.write_all(s.as_bytes());
        let _ = w.flush();
        let _ = writeln!(w, "{s}");
        s.len()
    }

    pub fn push(s: &str) -> usize {
        SINK.with(|v| v.borrow_mut().push(s.as_bytes().to_vec()));
        let mut out = std::io::stderr();
        let mut n = emit(&mut out, s);
        let mut buf: Vec<u8> = Vec::new();
        n += emit(&mut buf, s);
        n + buf.len()
    }
}
