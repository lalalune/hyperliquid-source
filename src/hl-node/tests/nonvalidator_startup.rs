use hl_node::cli::{CliAction, ParsedCommand, parse_args};
use node_runtime::{Chain, GossipArtifact, NodeError};

fn command(chain: &str, name: &str) -> ParsedCommand {
    let CliAction::Command(cmd) = parse_args(["--chain", chain, name]).unwrap() else {
        panic!("expected parsed command")
    };
    cmd
}

#[test]
fn chain_gate_precedes_loading_and_listener() {
    let no_read = |_| panic!("unexpected artifact read");
    assert_eq!(
        command("Local", "run-non-validator")
            .prepare_non_validator(no_read)
            .unwrap_err(),
        NodeError::Config("unsupported chain".into())
    );
    assert!(
        command("Local", "run-validator")
            .prepare_non_validator(no_read)
            .unwrap()
            .is_none()
    );
    let startup = command("Sandbox", "run-non-validator")
        .prepare_non_validator(no_read)
        .unwrap()
        .unwrap();
    let policy = startup.artifacts().snapshot();
    assert!(policy.signers.is_empty());
    assert_eq!((policy.index, policy.fraction), (0, 0.0));
    assert_eq!(startup.listen_address().to_string(), "0.0.0.0:4001");
}

#[test]
fn required_policy_crosses_first_poll_or_stops_startup() {
    for chain in [Chain::Testnet, Chain::Mainnet] {
        let cmd = command(chain.as_str(), "run-non-validator");
        let err = NodeError::Config("unavailable".into());
        assert_eq!(
            cmd.prepare_non_validator(|_| Err(err.clone())).unwrap_err(),
            err
        );
        let startup = cmd
            .prepare_non_validator(|actual| {
                assert_eq!(actual, chain);
                Ok(GossipArtifact {
                    index: u64::MAX,
                    fraction: 0.75,
                    ..Default::default()
                })
            })
            .unwrap()
            .unwrap();
        assert_eq!(startup.chain(), chain);
        let policy = startup.artifacts().snapshot();
        assert_eq!((policy.index, policy.fraction), (u64::MAX, 0.75));
        assert_eq!(startup.listen_address().to_string(), "0.0.0.0:4001");
    }
}
