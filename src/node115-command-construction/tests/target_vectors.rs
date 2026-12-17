//! Target-grounded boundary and adversarial tests for node #115
//! command program/argument construction (`RE-012-command-construction-115`, `#3906`).

use node115_command_construction::Command;

#[test]
fn classifies_program_kind_before_nul_conversion() {
    let bare = Command::new(b"hl-node");
    assert_eq!(bare.program_kind_raw(), 0);
    assert!(!bare.saw_nul());
    assert_eq!(bare.program_with_nul(), b"hl-node\0");

    let rel = Command::new(b"./bin/hl-node");
    assert_eq!(rel.program_kind_raw(), 1);
    assert!(!rel.saw_nul());

    let abs = Command::new(b"/usr/local/bin/hl-node");
    assert_eq!(abs.program_kind_raw(), 2);
    assert!(!abs.saw_nul());

    // Classification precedes NUL placeholder replacement:
    let abs_nul = Command::new(b"/bad\0path");
    assert_eq!(abs_nul.program_kind_raw(), 2);
    assert!(abs_nul.saw_nul());
    assert_eq!(abs_nul.program_with_nul(), b"<string-with-nul>\0");

    let rel_nul = Command::new(b"dir/bad\0");
    assert_eq!(rel_nul.program_kind_raw(), 1);
    assert!(rel_nul.saw_nul());
}

#[test]
fn push_argument_maintains_nul_terminated_argv_and_saw_nul_sticky_flag() {
    let mut cmd = Command::new(b"hl-node");
    assert_eq!(cmd.arguments_with_nul().len(), 1);
    assert_eq!(cmd.argv().len(), 2);
    assert!(cmd.argv().last().unwrap().is_null());

    cmd.push_argument(b"--chain");
    cmd.push_argument(b"Testnet");
    assert!(!cmd.saw_nul());
    assert_eq!(cmd.arguments_with_nul().len(), 3);
    assert_eq!(cmd.argv().len(), 4);
    assert!(cmd.argv()[3].is_null());
    assert_eq!(cmd.arguments_with_nul()[1], b"--chain\0");
    assert_eq!(cmd.arguments_with_nul()[2], b"Testnet\0");

    // Interior NUL in an argument marks saw_nul sticky and substitutes placeholder
    cmd.push_argument(b"arg\0bad");
    assert!(cmd.saw_nul());
    assert_eq!(cmd.arguments_with_nul()[3], b"<string-with-nul>\0");
    cmd.push_argument(b"clean-after");
    assert!(cmd.saw_nul());
    assert_eq!(cmd.argv().len(), 6);
    assert!(cmd.argv()[5].is_null());
}
