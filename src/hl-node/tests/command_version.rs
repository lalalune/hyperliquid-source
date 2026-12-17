use std::process::Command;

use hl_node::cli::Subcommand;

fn version(args: &[&str]) -> String {
    let output = Command::new(env!("CARGO_BIN_EXE_hl-node"))
        .args(args)
        .output()
        .unwrap();
    assert!(output.status.success(), "{args:?}: {:?}", output.status);
    assert!(output.stderr.is_empty(), "{args:?}");
    String::from_utf8(output.stdout)
        .unwrap()
        .trim_end()
        .to_string()
}

#[test]
fn root_version_reports_target_build_stamp() {
    let expected = "hl-node 28076c144c66d3f34ca321ac85ca19f461ade137|2026-10-25 16:48:13 +0800|uncommitted=false";
    for flag in ["--version", "-V"] {
        assert_eq!(version(&[flag]), expected);
        assert_eq!(version(&["--chain", "Local", flag]), expected);
    }
}

#[test]
fn child_version_reports_qualified_command_name_and_child_version() {
    for subcommand in Subcommand::ALL {
        let name = subcommand.as_str();
        let expected = format!("hl-node-{name} 0.1.0");
        for flag in ["--version", "-V"] {
            assert_eq!(version(&["--chain", "Local", name, flag]), expected);
        }
    }
}
