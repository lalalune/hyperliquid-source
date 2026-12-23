use node115_db::db_home::{CheckpointCandidate, CheckpointMode, DbHome, Staging};
use std::{
    ffi::{CStr, c_char, c_void},
    fs,
    path::PathBuf,
    sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst},
};

static TRACE: AtomicUsize = AtomicUsize::new(0);
static WATCH: AtomicBool = AtomicBool::new(false);
static SWAP: AtomicBool = AtomicBool::new(false);

unsafe extern "C" {
    fn __real_statx(fd: i32, name: *const c_char, flags: i32, mask: u32, out: *mut c_void) -> i32;
}

// The fixture is single threaded. Swap the live parent after the second
// source lookup to make the later recursive creation fail in the copy helper.
#[unsafe(no_mangle)]
unsafe extern "C" fn __wrap_statx(
    fd: i32,
    name: *const c_char,
    flags: i32,
    mask: u32,
    out: *mut c_void,
) -> i32 {
    let rc = unsafe { __real_statx(fd, name, flags, mask, out) };
    if WATCH.load(SeqCst) {
        let digit = match unsafe { CStr::from_ptr(name) }.to_bytes() {
            b"parent/live" => 1,
            b"archive/EvmState" => 2,
            b"parent" => 3,
            _ => return rc,
        };
        let next = TRACE.load(SeqCst) * 10 + digit;
        TRACE.store(next, SeqCst);
        if next == 1122 && SWAP.load(SeqCst) {
            fs::rename("parent", "old").unwrap();
            fs::write("parent", []).unwrap();
        }
    }
    rc
}

fn main() {
    let home = DbHome::new(std::path::Path::new("parent/live")).unwrap();
    let row = CheckpointCandidate {
        height: 5,
        path: PathBuf::from("archive"),
    };
    fs::create_dir_all(home.root()).unwrap();
    fs::create_dir_all("archive/EvmState").unwrap();
    for swap in [false, true] {
        let mut calls = 0;
        SWAP.store(swap, SeqCst);
        TRACE.store(0, SeqCst);
        WATCH.store(true, SeqCst);
        let failure = home
            .replay_evm_checkpoint(
                &row,
                CheckpointMode::Zero,
                &mut Staging::new("parent/live"),
                |_| {
                    calls += 1;
                    Err(std::io::Error::other("stop at command"))
                },
                |_| panic!("publication"),
                |_| panic!("sleep"),
            )
            .unwrap_err();
        WATCH.store(false, SeqCst);
        let trace = TRACE.load(SeqCst);
        let site = failure.unwrap_location();
        let error = failure.into_io_error();
        println!("swap={swap} trace={trace} copies={calls} site={site:?} {error}");
        assert_eq!(site, Some((291, 88)));
        assert_eq!(calls, usize::from(!swap));
        if swap {
            assert!(error.to_string().starts_with("ensure_dirs parent: "));
            assert!(trace.to_string().starts_with("112233"));
        } else {
            assert_eq!(trace, 112233);
        }
    }
}
