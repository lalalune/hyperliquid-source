// Independent offline comparison against the format record and gate opcodes.
// Run probe.py first to authenticate the ELF. Never open a filesystem DB here.
use node115_db::{db_hub::auxiliary_db_hub_path, owned_db_home::OwnedDbDir};
use std::path::Path;

fn main() {
    let elf = std::fs::read("artifacts/node/115/hl-node").unwrap();
    let len = usize::from(elf[0x443e3a]);
    let suffix = std::str::from_utf8(&elf[0x443e3b..0x443e3b + len]).unwrap();
    for (test, taken_opens) in [(0x51d0490, false), (0x51d06db, true)] {
        let jump = elf[test - 0x1000 + 4];
        for flag in 0..=u8::MAX {
            let taken = match jump {
                0x84 => flag == 0,
                0x85 => flag != 0,
                _ => panic!("unexpected branch"),
            };
            for prefix in ["", "/", "x", "x/", "α//"] {
                let output = auxiliary_db_hub_path(Path::new(prefix), flag);
                let expected = (taken == taken_opens).then(|| format!("{prefix}{suffix}"));
                assert_eq!(
                    output.as_deref().map(|p| p.to_str().unwrap()),
                    expected.as_deref()
                );
            }
        }
        println!("{test:x} jump {jump:x} passed 256 bytes x 5 prefixes");
    }

    // Aliases on disk must still be distinct live registration keys.
    for name in ["Exchange", "Rpc"] {
        let owners = ["x", "x/"].map(|prefix| {
            let root = auxiliary_db_hub_path(Path::new(prefix), 1).unwrap();
            OwnedDbDir::new(format!("{}/{name}", root.to_str().unwrap()))
        });
        assert_ne!(owners[0].path(), owners[1].path());
        println!("live keys {:?} {:?}", owners[0].path(), owners[1].path());
    }
}
