use hl_node::cli::{CliAction, CliError, Subcommand, parse_args};

#[test]
fn repeated_root_string_waits_for_child_and_display() {
    let mut mismatches = 0;
    for first in [&["--key"][..], &["--key=one"], &["--key", "one"]] {
        for second in [&["--key=two"][..], &["--key", "two"], &["--key="]] {
            for (tail, expected) in [
                (
                    &["run-validator"][..],
                    Err(CliError::RepeatedOption("key".into())),
                ),
                (&["--help"], Ok(CliAction::Help)),
                (
                    &["run-validator", "--help"],
                    Ok(CliAction::CommandHelp(Subcommand::RunValidator)),
                ),
                (
                    &["run-validator", "--unknown"],
                    Err(CliError::UnknownOption("--unknown".into())),
                ),
                (
                    &["run-validator", "--replica-cmds-style=bad"],
                    Err(CliError::InvalidReplicaStyle("bad".into())),
                ),
            ] {
                let args = [&["--chain=Local"][..], first, second, tail].concat();
                let got = parse_args(args.iter().copied());
                if got != expected {
                    println!("{args:?} => {got:?}, expected {expected:?}");
                    mismatches += 1;
                }
            }
        }
    }
    println!("45 cases, {mismatches} mismatches");
    assert_eq!(mismatches, 0);
}
