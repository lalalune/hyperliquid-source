use node115_checkpoint_discovery::scan_message;
use node115_db::db_home::DbHome;
use std::{fs, path::PathBuf};

fn main() {
    let root = PathBuf::from(std::env::args_os().nth(1).unwrap());
    let home = DbHome::new(&root).unwrap();
    let outer = home.checkpoint_subdir();
    let rendered = scan_message(&outer).unwrap_err();
    let typed = home.scan_checkpoints().unwrap_err();
    assert_eq!(typed.to_string(), rendered);
    assert!(home.find_checkpoint_at(7).is_none());
    print!("{rendered}");
    fs::write(outer.join("7/CHECKPOINT_COMPLETE_EVMSTATE"), []).unwrap();
    let hit = home.find_checkpoint_at(7).unwrap();
    assert_eq!(hit.path, outer.join("7"));
    assert_eq!(hit.height, 7);
    assert!(home.find_checkpoint_at(8).is_none());
}
