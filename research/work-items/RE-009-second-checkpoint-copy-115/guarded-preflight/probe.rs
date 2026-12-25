use node115_db::db_home::{CheckpointCandidate, DbHome};
use std::{
    ffi::{CStr, c_char, c_void},
    fs,
    path::PathBuf,
    sync::atomic::{AtomicUsize, Ordering::SeqCst},
};

static COUNT: AtomicUsize = AtomicUsize::new(0);
static CASE: AtomicUsize = AtomicUsize::new(0);
unsafe extern "C" {
    fn __real_statx(fd: i32, path: *const c_char, flags: i32, mask: u32, out: *mut c_void) -> i32;
}

// Only the independently compiled probe is linked with --wrap=statx.
// Redirect one lookup to a different real inode or an absent child.
#[unsafe(no_mangle)]
unsafe extern "C" fn __wrap_statx(
    fd: i32,
    path: *const c_char,
    flags: i32,
    mask: u32,
    out: *mut c_void,
) -> i32 {
    let name = unsafe { CStr::from_ptr(path) }.to_bytes();
    let case = CASE.load(SeqCst);
    let watched = match case {
        1..=4 => name.ends_with(b"/CHECKPOINT_COMPLETE_EVMSTATE"),
        5..=8 => name.ends_with(b"/archive/EvmState"),
        _ => name.ends_with(b"/checkpoint/73"),
    };
    let mut alt = Vec::new();
    let mut target = path;
    if watched {
        let n = COUNT.fetch_add(1, SeqCst) + 1;
        let suffix: &[u8] = match (case, n) {
            (1 | 5 | 9, 2) | (3 | 7, 1) => b".absent\0",
            (2 | 6 | 10, 2) | (4 | 8, 1) => b".other\0",
            _ => b"",
        };
        if !suffix.is_empty() {
            alt.extend_from_slice(name);
            alt.extend_from_slice(suffix);
            target = alt.as_ptr().cast();
        }
    }
    unsafe { __real_statx(fd, target, flags, mask, out) }
}

fn main() {
    let root = PathBuf::from(std::env::args_os().nth(1).unwrap());
    let db = DbHome::new(&root).unwrap();
    let selected = CheckpointCandidate {
        height: 73,
        path: root.join("archive"),
    };
    let dir = db.checkpoint_dir_for_height(73);
    fs::create_dir_all(&dir).unwrap();
    let marker = dir.join("CHECKPOINT_COMPLETE_EVMSTATE");
    fs::write(&marker, []).unwrap();
    fs::create_dir(marker.with_extension("other")).unwrap();
    fs::create_dir_all(selected.path.join("EvmState")).unwrap();
    fs::write(selected.path.join("EvmState.other"), []).unwrap();
    fs::write(dir.with_extension("other"), []).unwrap();
    let mut ok = true;
    for case in 1..=11 {
        if case == 5 {
            fs::remove_file(&marker).unwrap();
        }
        COUNT.store(0, SeqCst);
        CASE.store(case, SeqCst);
        let result = db.prepare_checkpoint_backup(&selected);
        CASE.store(0, SeqCst);
        let count = COUNT.load(SeqCst);
        let outcome = match result {
            Ok(Some(cmd)) => {
                assert_eq!(cmd.get_args().last().unwrap(), dir.join("EvmState"));
                "copy"
            }
            Ok(None) => "skip",
            Err(e) if e.kind() == std::io::ErrorKind::NotADirectory => "reject",
            Err(e) => panic!("{e}"),
        };
        println!("{case} probes={count} outcome={outcome}");
        let expected = match case {
            4 => "skip",
            5..=7 => "reject",
            _ => "copy",
        };
        // mkdir -p on an existing directory does one more lookup after EEXIST.
        ok &= outcome == expected
            && count
                == match case {
                    3 | 7 => 1,
                    9 | 10 => 3,
                    _ => 2,
                };
    }
    assert!(ok);
}
