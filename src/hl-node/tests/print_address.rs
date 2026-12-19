//! `print-address` (node #115 command tag 9, case 0x2ae5286) run as a
//! process with generated keys. See RE-012-i11358-print-address.
use std::process::{Command, Output};

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_hl-node")).args(args).output().unwrap()
}

/// `{time} WARN >>> {program} @@ {address}\n\n` with the time in
/// `%Y-%m-%dT%H:%M:%S%.3fZ`.
fn address_of(stdout: &[u8]) -> String {
    let text = std::str::from_utf8(stdout).unwrap();
    let line = text.strip_suffix("\n\n").expect("the line ends with two newlines");
    assert!(!line.contains('\n'), "{text:?}");
    let (time, rest) = line.split_once(" WARN >>> ").unwrap();
    let time = time.as_bytes();
    assert_eq!(time.len(), 24, "{line}");
    for (i, byte) in time.iter().enumerate() {
        match i {
            4 | 7 => assert_eq!(*byte, b'-'),
            10 => assert_eq!(*byte, b'T'),
            13 | 16 => assert_eq!(*byte, b':'),
            19 => assert_eq!(*byte, b'.'),
            23 => assert_eq!(*byte, b'Z'),
            _ => assert!(byte.is_ascii_digit(), "{line}"),
        }
    }
    let (program, address) = rest.split_once(" @@ ").unwrap();
    assert_eq!(program, "hl-node");
    address.to_owned()
}

#[test]
fn generated_keys_print_their_addresses() {
    for (key, address) in [
        (
            "0x0000000000000000000000000000000000000000000000000000000000000001",
            "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf",
        ),
        (
            "4C0883A69102937D6231471B5DBB6204FE5129617082792AE468D01A3F362318",
            "0x2c7536e3605d9c16a7a3d7b1898e529396a65c23",
        ),
    ] {
        for chain in ["Local", "Testnet", "Mainnet"] {
            let out = run(&["--chain", chain, "--key", key, "print-address"]);
            assert!(out.status.success(), "{chain}: {out:?}");
            assert!(out.stderr.is_empty(), "{chain}: {out:?}");
            assert_eq!(address_of(&out.stdout), address);
        }
    }
}

#[test]
fn bad_keys_panic_with_the_target_messages() {
    for (args, message) in [
        (&["--chain", "Local", "print-address"][..], "no wallet key provided"),
        (&["--chain", "Local", "--key", "0xab", "print-address"], "could not parse wallet key: Invalid input length"),
        (
            &["--chain", "Local", "--key", "0xg0", "print-address"],
            "could not parse wallet key: Invalid character 'g' at position 0",
        ),
        (
            &["--chain", "Local", "--key", "0000000000000000000000000000000000000000000000000000000000000000", "print-address"],
            "invalid wallet key: invalid key",
        ),
    ] {
        let out = run(args);
        assert_eq!(out.status.code(), Some(101), "{args:?}: {out:?}");
        assert!(out.stdout.is_empty(), "{args:?}: {out:?}");
        let stderr = String::from_utf8(out.stderr).unwrap();
        assert!(stderr.contains(message), "{args:?}: {stderr}");
    }
}
