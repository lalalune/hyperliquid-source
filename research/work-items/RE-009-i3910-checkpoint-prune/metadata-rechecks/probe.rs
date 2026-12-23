use node115_db::db_home::{DbHome, Staging};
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
        1..=4 => name.ends_with(b"/checkpoint/7"),
        5..=7 => name.ends_with(b"/marker"),
        _ => false,
    };
    let mut alt = Vec::new();
    let mut target = path;
    if watched {
        let n = COUNT.fetch_add(1, SeqCst) + 1;
        let suffix: &[u8] = match (case, n) {
            (1, 2) | (5, 2) | (3, 1) => b".absent\0",
            (2, 2) | (6, 2) | (4, 1) => b".other\0",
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
    for height in [8, 7, 6] {
        let dir = db.checkpoint_dir_for_height(height);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("CHECKPOINT_COMPLETE"), []).unwrap();
    }
    fs::write(db.checkpoint_subdir().join("7.other"), []).unwrap();
    let mut ok = true;
    for case in 1..=4 {
        let mut visits = Vec::new();
        db.prune_checkpoints_with(
            0,
            |p| {
                let h = p
                    .file_name()
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .parse::<u64>()
                    .unwrap();
                visits.push(h);
                if h == 8 {
                    COUNT.store(0, SeqCst);
                    CASE.store(case, SeqCst);
                }
                Ok(())
            },
            |_| panic!(),
        )
        .unwrap();
        CASE.store(0, SeqCst);
        let count = COUNT.load(SeqCst);
        println!("prune {case}: probes={count} visits={visits:?}");
        ok &= count == if case == 3 { 1 } else { 2 }
            && visits == if case == 4 { vec![8, 7, 6] } else { vec![8, 6] };
    }
    let marker = root.join("marker");
    fs::write(&marker, b"existing").unwrap();
    fs::create_dir(root.join("marker.other")).unwrap();
    for case in 5..=7 {
        let mut stage = Staging::new(root.to_str().unwrap()).with_names(|| format!("stage-{case}"));
        let mut moves = 0;
        COUNT.store(0, SeqCst);
        CASE.store(case, SeqCst);
        let result = stage
            .touch(&marker, &mut |_| {
                moves += 1;
                Ok(())
            })
            .transpose()
            .unwrap();
        CASE.store(0, SeqCst);
        let count = COUNT.load(SeqCst);
        println!("touch {case}: probes={count} moves={moves}");
        ok &= count == 2 && moves == usize::from(case != 7) && result.is_some() == (case != 7);
        assert_eq!(fs::read(&marker).unwrap(), b"existing");
    }
    assert!(ok);
}
