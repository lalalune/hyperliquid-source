use hl_node::cli::{CliAction, CliError, parse_args};

#[test]
fn a_child_cannot_set_or_replace_the_root_chain() {
    for mode in ["run-validator", "run-non-validator"] {
        for root in [vec![], vec!["--chain", "Mainnet"], vec!["--chain=Testnet"]] {
            for child in [vec!["--chain", "Testnet"], vec!["--chain=Mainnet"]] {
                let mut argv = root.clone();
                argv.push(mode);
                argv.extend_from_slice(&child);
                let frontend = parse_args(argv.iter().copied());
                let runtime = node_runtime::parse_args(&argv);
                assert!(
                    matches!(&frontend, Err(CliError::UnknownOption(name)) if name == child[0])
                        && runtime.is_err(),
                    "{argv:?}: {frontend:?}, {runtime:?}"
                );
            }
        }
    }
}

#[test]
fn both_root_spellings_still_select_the_chain() {
    for mode in ["run-validator", "run-non-validator"] {
        for mut argv in [vec!["--chain", "Testnet"], vec!["--chain=Testnet"]] {
            argv.extend([mode, "--write-trades"]);
            let CliAction::Command(command) = parse_args(argv.iter().copied()).unwrap() else {
                panic!("expected a run command");
            };
            assert_eq!(command.chain, global_constants::ChainName::Testnet);
            let runtime = node_runtime::parse_args(&argv).unwrap();
            assert_eq!(runtime.chain, node_runtime::Chain::Testnet);
        }
    }
}
