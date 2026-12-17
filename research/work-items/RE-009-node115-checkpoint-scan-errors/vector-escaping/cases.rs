#[path = "../../../../src/node115-checkpoint-discovery/src/lib.rs"]
mod discovery;

use discovery::{find_checkpoint, scan_message};
use std::{fs, path::Path};

fn main() {
    for (name, escaped) in [
        ("a'b", "a'b"),
        ("a\nb", r"a\nb"),
        ("a\rb\t", r"a\rb\t"),
        ("a\"b\\", r#"a\"b\\"#),
        ("x\x01\x1f", r"x\u{1}\u{1f}"),
        ("β\u{301}\u{202e}", r"β\u{301}\u{202e}"),
    ] {
        let root = Path::new(name);
        fs::create_dir_all(root.join("42")).unwrap();
        fs::create_dir(root.join("+0042")).unwrap();
        let list = format!(r#"["{escaped}/42", "{escaped}/42"]"#);
        let expected = format!("unable to load any current checkpoint from {list} {list}");
        assert_eq!(scan_message(root).unwrap_err(), expected);
        assert!(find_checkpoint(root, 42).is_none());
        fs::write(root.join("42/CHECKPOINT_COMPLETE"), []).unwrap();
        assert_eq!(find_checkpoint(root, 42).unwrap().path, root.join("42"));
        assert!(find_checkpoint(root, 41).is_none());
        println!("{expected}");
    }
}
