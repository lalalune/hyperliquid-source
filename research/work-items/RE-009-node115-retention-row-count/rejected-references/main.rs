#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[path = "../scan-ownership/probe.rs"]
mod probe;

#[repr(align(32))]
pub struct Wide(pub u8);

#[unsafe(no_mangle)]
pub fn append_wide(rows: &mut Vec<Wide>, row: Wide) {
    rows.push(row)
}

fn main() {
    use probe::discovery::{find_checkpoint, scan, scan_message};
    use std::fs;
    std::hint::black_box(probe::other_layout as *const ());
    std::hint::black_box(append_wide as *const ());
    std::hint::black_box(scan_message as *const ());
    let dir = std::path::PathBuf::from(std::env::args_os().nth(1).unwrap());
    assert_eq!(
        scan_message(&dir).unwrap_err(),
        "no checkpoints to load: {}"
    );
    for n in 1..=129 {
        fs::create_dir(dir.join(n.to_string())).unwrap();
        if ![1, 4, 5, 8, 9, 16, 17, 33, 65, 129].contains(&n) {
            continue;
        }
        let names: Vec<_> = (1..=n).rev().map(|i| dir.join(i.to_string())).collect();
        let full = format!("unable to load any current checkpoint from {names:?} {names:?}");
        let expected = if full.len() >= 10000 {
            format!("{}[...]", &full[..10000])
        } else {
            full
        };
        let message = scan_message(&dir).unwrap_err();
        assert_eq!(message, expected);
        assert_eq!(message, scan(&dir).unwrap_err().to_string());
        assert!(find_checkpoint(&dir, 1).is_none());
        println!("rejected {n} clipped {}", message.ends_with("[...]"));
    }
    fs::create_dir(dir.join("+0001")).unwrap();
    fs::write(dir.join("1/CHECKPOINT_COMPLETE_EVMSTATE"), []).unwrap();
    fs::write(dir.join("129/CHECKPOINT_COMPLETE"), []).unwrap();
    let rows = scan_message(&dir).unwrap();
    assert_eq!(rows, scan(&dir).unwrap());
    assert!(rows.iter().map(|r| r.height).eq([129, 1, 1]));
    assert_ne!(
        rows[1].path.as_os_str().as_encoded_bytes().as_ptr(),
        rows[2].path.as_os_str().as_encoded_bytes().as_ptr()
    );
    assert_eq!(find_checkpoint(&dir, 1).as_ref(), Some(&rows[1]));
    assert!(find_checkpoint(&dir, 128).is_none());
    println!("mixed 129 1 1, miss 128");
}
