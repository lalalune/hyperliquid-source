//! Scripted import writes for RE-001 #3906. The proof verifier compares the
//! emitted call inputs against interpreted #115 bytes with the same writes.
use core::ffi::CStr;
use node115_entropy_provider::{Caches, Os, RANDOM_PATH, UNINIT, URANDOM_PATH, fill};

#[derive(Clone, Copy)]
struct PollRecord {
    fd: i32,
    events: i16,
    revents: i16,
}

#[derive(Default)]
struct Script {
    // The scalar Os hook has no out parameter. Retain the target record
    // from the first poll through close, separately from the saved fd.
    record: Option<PollRecord>,
    scalar_only: bool,
    seen: Vec<PollRecord>,
    closed: Vec<i32>,
    locked: bool,
    terminal: i32,
}

impl Os for Script {
    fn getrandom(&mut self, _: &mut [u8]) -> isize {
        unreachable!()
    }
    fn read(&mut self, _: i32, _: &mut [u8]) -> isize {
        unreachable!()
    }
    fn lock(&mut self, _: &mut u64) {
        assert!(!self.locked);
        self.locked = true;
    }
    fn unlock(&mut self) {
        assert!(self.locked);
        self.locked = false;
    }
    fn open(&mut self, path: &CStr, flags: i32) -> i32 {
        assert!(self.locked);
        assert_eq!(flags, 0x80000);
        if path == RANDOM_PATH {
            7
        } else {
            assert_eq!(path, URANDOM_PATH);
            assert_eq!(self.closed, [7]);
            19
        }
    }
    fn errno(&mut self) -> i32 {
        [4, 11, 12][self.seen.len() - 1]
    }
    fn poll(&mut self, fd: i32, events: i16, timeout: i32) -> i32 {
        // 0x1771add initializes once. 0x1771b7c takes the same address.
        let initial = PollRecord {
            fd,
            events,
            revents: 0,
        };
        if self.scalar_only {
            self.record = None;
        }
        let r = self.record.get_or_insert(initial);
        assert!(self.locked);
        assert_eq!(timeout, -1);
        self.seen.push(*r);
        match self.seen.len() {
            1 => r.revents = i16::MIN,
            2 => {
                *r = PollRecord {
                    fd: -3,
                    events: 9,
                    revents: -1,
                }
            }
            3 => return self.terminal,
            _ => panic!("unexpected retry"),
        }
        -1
    }
    fn close(&mut self, fd: i32) {
        assert!(self.locked);
        // Both exits use the copy saved before poll at 0x1771ad9.
        assert!(self.record.take().is_some());
        self.closed.push(fd);
    }
}

fn main() {
    for (terminal, scalar_only) in [(0, false), (1, false), (-1, false), (0, true)] {
        let mut os = Script {
            terminal,
            scalar_only,
            ..Script::default()
        };
        let mut state = Caches {
            has_getrandom: 0,
            fd: UNINIT,
        };
        let status = fill(&mut state, &mut os, &mut []);
        let trace = os
            .seen
            .iter()
            .map(|r| format!("{},{},{}", r.fd, r.events, r.revents.cast_unsigned()))
            .collect::<Vec<_>>()
            .join("/");
        let kind = if scalar_only { "SCALAR" } else { "TRACE" };
        println!(
            "{kind} {terminal} {trace} {} {status} {}",
            os.closed[0], state.fd
        );

        assert_eq!(os.closed, [7]);
        assert!(!os.locked);
        assert_eq!(
            (status, state.fd),
            if terminal < 0 { (12, UNINIT) } else { (0, 19) }
        );
    }
}
