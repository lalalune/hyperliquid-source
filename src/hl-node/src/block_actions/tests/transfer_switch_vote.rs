// SPDX-License-Identifier: MIT
//! RE-010 #3912. Vote ii and the chain-3 contract request check.
use super::*;
use action_wire::user::ContainerMode;
use action_wire::user::nested::{NestedAction, SpotDeploy, global::GlobalVote};

fn submit(l: &mut Ledgers, chain: ChainName, sec: u64, who: Address, bytes: Vec<u8>) -> Result<ActionResult, String> {
    let nonce = START + sec * 1_000;
    let named = NamedAction::parse(&bytes).unwrap();
    let step = plan_step(&bytes, &named, chain, l)?;
    let action = Planned {
        context: ActionContext {
            chain: if chain == ChainName::Mainnet { ChainSelector::Mainnet } else { ChainSelector::Testnet },
            nonce,
            vault_address: None,
            expires_after: None,
        },
        signer: Ok(who),
        known_user: false,
        named: None,
        multi_sig: None,
        broadcaster: None,
        step,
    };
    let plan = Plan { chain, time_ms: nonce, sub_ms_ns: 0, bundles: vec![], actions: vec![action] };
    Ok(plan.run(l, 1)?.remove(0))
}

fn setup(chain: ChainName) -> (Ledgers, Address) {
    let mut l = Ledgers::new(chain);
    let listed = exchange::global_vote::listed_addresses(chain as u8)[0];
    l.begin_block.bucket_millis = 1_000;
    l.l1_validators = three_validators();
    for user in [OWNER, listed, [1; 20], [2; 20]] {
        l.spot.user_states.entry(user).or_default();
    }
    let seed = with_spot_orders();
    l.spot.tokens = seed.spot.tokens;
    l.deployment = seed.deployment;
    let market = l.deployment.as_mut().unwrap().spot_market.as_mut().unwrap();
    market.pairs.tokens[1].deployer = Some(OWNER);
    market.records = Some(Default::default());
    (l, listed)
}

fn vote(on: bool) -> Vec<u8> {
    GlobalVote::ii(on).encode(ContainerMode::Map).unwrap()
}

fn request(decimals: i8) -> Vec<u8> {
    NestedAction::SpotDeploy(SpotDeploy::RequestEvmContract {
        token: 1, address: [0xc1; 20], evm_extra_wei_decimals: decimals,
    }).encode(ContainerMode::Map).unwrap()
}

#[test]
fn selection_and_restore_control_contract_requests_on_chain_three_only() {
    for chain in [ChainName::Testnet, ChainName::Mainnet] {
        let (mut l, listed) = setup(chain);
        let closed = if chain == ChainName::Mainnet { ActionResult::Rejected(0x91) } else { APPLIED };
        fn records(l: &Ledgers) -> &crate::spot_deploy::TokenRecords {
            l.deployment.as_ref().unwrap().spot_market.as_ref().unwrap().records.as_ref().unwrap()
        }
        assert_eq!(submit(&mut l, chain, 1, OWNER, request(0)).unwrap(), closed);
        for (i, enable) in [true, false].into_iter().enumerate() {
            let start = 2 + i as u64 * 4;
            for (offset, signer) in [[1; 20], [2; 20]].into_iter().enumerate() {
                assert_eq!(submit(&mut l, chain, start + offset as u64, signer, vote(enable)).unwrap(), APPLIED);
            }
            l = Ledgers::decode(chain, &l.encode()).unwrap();
            assert_eq!(records(&l).evm_requests_open, !enable);
            let before = records(&l).evm_requests.clone();
            assert_eq!(submit(&mut l, chain, start + 2, listed, vote(enable)).unwrap(), APPLIED);
            l = Ledgers::decode(chain, &l.encode()).unwrap();
            assert_eq!(records(&l).evm_requests_open, enable);
            assert_eq!(records(&l).evm_requests, before);
            assert!(l.l1_to_evm.is_none());
            let result = submit(&mut l, chain, start + 3, OWNER, request(1 + i as i8)).unwrap();
            assert_eq!(result, if enable { APPLIED } else { closed.clone() });
            let decimals = if result == APPLIED { 1 + i as i8 } else { 1 };
            assert_eq!(records(&l).evm_requests[&1], ([0xc1; 20], decimals));
        }
    }
}

#[test]
fn missing_records_are_required_only_when_the_vote_decides() {
    let chain = ChainName::Testnet;
    let (mut l, listed) = setup(chain);
    l.deployment.as_mut().unwrap().spot_market.as_mut().unwrap().records = None;
    for (i, signer) in [[1; 20], listed].into_iter().enumerate() {
        assert_eq!(submit(&mut l, chain, i as u64 + 1, signer, vote(true)).unwrap(), APPLIED);
    }
    let err = submit(&mut l, chain, 3, [2; 20], vote(true)).unwrap_err();
    assert_eq!(err, "action 0: spotDeploy token records are not known");
    assert!(l.deployment.unwrap().spot_market.unwrap().records.is_none());
}
