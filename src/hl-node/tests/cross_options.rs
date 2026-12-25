use hl_node::cli::{CliAction, CliError, Subcommand, parse_args};

#[test]
fn root_interruptions_preserve_the_original_bucket() {
    let mut misses = 0;
    for (name, following, supplied) in [
        ("chain", &["--key=label"][..], "--chain=Local"),
        ("chain", &["--key", "label"], "--chain=Local"),
        ("chain", &["--key="], "--chain=Local"),
        ("key", &["--chain=Sandbox"], "--key=label"),
        ("key", &["--chain", "Local"], "--key="),
    ] {
        let bare = format!("--{name}");
        for (suffix, expected) in [
            (
                &["run-validator"][..],
                Err(CliError::MissingOptionValue(name.into())),
            ),
            (
                &[supplied, "run-validator"],
                Err(CliError::RepeatedOption(name.into())),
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
            let args = [&[bare.as_str()][..], following, suffix].concat();
            let got = parse_args(args.iter().copied());
            if got != expected {
                println!("{args:?} => {got:?}, expected {expected:?}");
                misses += 1;
            }
        }
    }
    println!("30 cases, {misses} mismatches");
    assert_eq!(misses, 0);
}

#[test]
fn separate_lookup_miss_and_attached_data_diverge() {
    for token in ["--other", "--chain-extra=Local", "--key-extra"] {
        assert_eq!(
            parse_args(["--chain=Local", "--key", token, "run-validator"]),
            Err(CliError::UnknownOption(token.into()))
        );
        let attached = format!("--key={token}");
        let Ok(CliAction::Command(cmd)) = parse_args(["--chain=Local", &attached, "run-validator"])
        else {
            panic!()
        };
        assert_eq!(cmd.key.as_deref(), Some(token));
    }
}
