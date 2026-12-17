use node115_owned_frame_send::{FrameSender, Poll};
use std::alloc::{GlobalAlloc, Layout, System};
use std::borrow::Cow;
use std::io::{self, Write};
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

struct Watch;
#[global_allocator]
static ALLOC: Watch = Watch;
static BODY: AtomicUsize = AtomicUsize::new(0);
static WIRE: AtomicUsize = AtomicUsize::new(0);
static ORDER: AtomicUsize = AtomicUsize::new(0);

// Single threaded. Record only the first release of each observed address.
unsafe impl GlobalAlloc for Watch {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        for (slot, tag) in [(&WIRE, 1), (&BODY, 2)] {
            if slot.compare_exchange(p as usize, 0, SeqCst, SeqCst).is_ok() {
                ORDER.store(10 * ORDER.load(SeqCst) + tag, SeqCst);
            }
        }
        unsafe { System.dealloc(p, l) }
    }
}
struct Sink(usize, u8);
impl Write for Sink {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        self.0 += 1;
        match self.0 {
            1 => {
                WIRE.store(b.as_ptr() as usize, SeqCst);
                assert_eq!(&b[..5], &[0, 0, 0, 7, self.1]);
                Ok(2)
            }
            2 => Err(io::ErrorKind::WouldBlock.into()),
            3 => match self.1 {
                1 => Ok(b.len()),
                0 => Err(io::ErrorKind::BrokenPipe.into()),
                _ => Ok(0),
            },
            _ => unreachable!(),
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        unreachable!()
    }
}
fn main() {
    for owned in [true, false] {
        for exit in 0..4 {
            let mut w = Sink(0, owned as u8);
            let mut b = vec![2, 0, 0, 0, 0x20, 65, 66];
            ORDER.store(0, SeqCst);
            BODY.store(b.as_ptr() as usize, SeqCst);
            let payload = if owned {
                Cow::Owned(std::mem::take(&mut b))
            } else {
                Cow::Borrowed(b.as_slice())
            };
            let mut s = FrameSender::from_selected(payload).unwrap();
            assert_eq!(s.poll(&mut w).unwrap(), Poll::Pending);
            assert_eq!(ORDER.load(SeqCst), 0);
            assert_eq!(s.charged(), 12);
            w.1 = exit;
            match exit {
                0 => assert_eq!(
                    s.poll(&mut w).unwrap_err().kind(),
                    io::ErrorKind::BrokenPipe
                ),
                1 => assert_eq!(s.poll(&mut w).unwrap(), Poll::Complete),
                2 => assert_eq!(s.poll(&mut w).unwrap_err().kind(), io::ErrorKind::WriteZero),
                _ => (),
            }
            assert_eq!(s.is_released(), exit != 3);
            if exit != 3 {
                assert_eq!(ORDER.load(SeqCst), if owned { 12 } else { 1 });
            }
            drop(s);
            let order = ORDER.load(SeqCst);
            assert_eq!(order, if owned { 12 } else { 1 });
            BODY.store(0, SeqCst);
            println!("owned={owned} exit={exit} release={order}");
        }
    }
}
