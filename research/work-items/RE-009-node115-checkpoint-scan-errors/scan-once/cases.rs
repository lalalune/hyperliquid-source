use node115_db::db_home::DbHome;
use std::{fs, panic, path::Path};

fn main() {
    panic::set_hook(Box::new(|_| {}));
    let case = std::env::args().nth(1).unwrap();
    let home = DbHome::new(Path::new(".")).unwrap();
    fs::create_dir_all("checkpoint/other").unwrap();
    if case != "empty" {
        fs::create_dir("checkpoint/7").unwrap();
    }
    if case == "success" {
        fs::write("checkpoint/7/CHECKPOINT_COMPLETE", []).unwrap();
    }
    let outcome = panic::catch_unwind(|| home.scan_checkpoints());
    println!("{case} scan_panicked={}", outcome.is_err());
}
