use node_runtime::VISOR_STAGING_NOT_READY;

#[test]
fn staging_directory_includes_for_use() {
    assert_eq!(VISOR_STAGING_NOT_READY.len(), 31);
    assert_eq!(VISOR_STAGING_NOT_READY, "visor_staging_NOT_READY_FOR_USE");
}

#[test]
fn alerter_selects_the_remote_active_path_independently_of_local_indices() {
    use node_runtime::{Chain, firewall::TimeLockInput};

    let ordinary = "visor_staging_NOT_READY_FOR_USE/active";
    let publisher = "validator-publisher/visor_staging_NOT_READY_FOR_USE/active";
    for chain in [Chain::Local, Chain::Sandbox, Chain::Testnet, Chain::Mainnet] {
        for (is_publisher, expected, length) in [(false, ordinary, 38), (true, publisher, 58)] {
            for (last, active) in [(0, 0), (0, u64::MAX), (u64::MAX, 0)] {
                let input = TimeLockInput {
                    last,
                    active,
                    chain,
                    publisher: is_publisher,
                };
                let (selected, path) = input.staging_active_request();
                assert_eq!(selected, chain);
                assert_eq!(path.len(), length);
                assert_eq!(path, expected);
            }
        }
    }
}
