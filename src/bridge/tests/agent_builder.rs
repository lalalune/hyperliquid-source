use bridge::request::{AgentRequest, ContractLookup, OwnedBridgeAgent};
use bridge::{bridge_preimage_digest, canonical_bridge2_address, BridgeRequest};
use global_constants::ChainName;
use std::mem::{offset_of, size_of};

struct Fixture<const TAG: u8>(BridgeRequest);

impl<const TAG: u8> AgentRequest for Fixture<TAG> {
    type Key = String;

    fn request_hash(&self) -> [u8; 32] {
        self.0.inner_hash()
    }

    fn key(name: &str) -> String {
        name.to_owned()
    }

    fn lookup(key: String, mode: u8) -> ContractLookup {
        let address = match (key.as_str(), mode) {
            ("Bridge2Mainnet", 2) => canonical_bridge2_address(ChainName::Mainnet).unwrap(),
            ("Bridge2Testnet", 3) => canonical_bridge2_address(ChainName::Testnet).unwrap(),
            ("Bridge2Sandbox", 3) => [0x51; 20],
            ("Bridge2Local", 3) => [0x52; 20],
            _ => panic!("unexpected registry selection"),
        };
        ContractLookup {
            present: TAG,
            address,
        }
    }

    fn connection_id(pair: &([u8; 20], [u8; 32])) -> [u8; 32] {
        assert_ne!(TAG, 0, "hashed an absent lookup");
        bridge_preimage_digest(&pair.0, &pair.1)
    }
}

fn request() -> BridgeRequest {
    BridgeRequest::RequestWithdrawal {
        user: [0x11; 20],
        destination: [0x22; 20],
        usd: 1,
        nonce: u64::MAX,
    }
}

#[test]
fn native_layout_and_chain_selection() {
    assert_eq!(size_of::<ContractLookup>(), 21);
    assert_eq!(offset_of!(ContractLookup, address), 1);
    assert_eq!(size_of::<OwnedBridgeAgent>(), 88);
    assert_eq!(offset_of!(OwnedBridgeAgent, source), 0);
    assert_eq!(offset_of!(OwnedBridgeAgent, connection_id), 24);
    assert_eq!(offset_of!(OwnedBridgeAgent, chain_id), 56);
    use ChainName::*;
    let fixture = Fixture::<1>(request());
    for (chain, id, address) in [
        (Mainnet, 42161, bridge::BRIDGE2_MAINNET_ADDRESS),
        (Testnet, 421614, bridge::BRIDGE2_TESTNET_ADDRESS),
        (Sandbox, 421614, [0x51; 20]),
        (Local, 421614, [0x52; 20]),
    ] {
        let agent = fixture.build_agent(chain);
        assert_eq!(agent.source.as_bytes(), b"a");
        assert_eq!(agent.source.capacity(), 1);
        assert_eq!(agent.chain_id, [id, 0, 0, 0]);
        assert_eq!(
            agent.connection_id,
            fixture.0.to_agent_payload(chain, &address).connection_id
        );
    }
}

#[test]
fn caller_tests_nonzero_without_assuming_the_producers_tag_range() {
    let a = Fixture::<1>(request()).build_agent(ChainName::Mainnet);
    let b = Fixture::<255>(request()).build_agent(ChainName::Mainnet);
    assert_eq!(a, b);
}

#[test]
#[should_panic(expected = "Option::unwrap()")]
fn missing_registry_entry_panics_before_encoding() {
    Fixture::<0>(request()).build_agent(ChainName::Testnet);
}
