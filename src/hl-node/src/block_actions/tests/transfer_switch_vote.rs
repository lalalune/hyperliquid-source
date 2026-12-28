// SPDX-License-Identifier: MIT
//! RE-010 #3912. Votes ee and ii control distinct EVM settings.
use super::*;
use action_wire::user::ContainerMode;
use action_wire::user::nested::{NestedAction, SpotDeploy, global::GlobalVote};

fn submit(l: &mut Ledgers, chain: ChainName, sec: u64, who: Address, bytes: Vec<u8>) -> Result<ActionResult, String> {
    Ok(planned(l, chain, START + sec * 1_000, who, bytes)?.run(l, 1)?.remove(0))
}

fn planned(l: &Ledgers, chain: ChainName, nonce: u64, who: Address, bytes: Vec<u8>) -> Result<Plan, String> {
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
        known_user: action_class(named.variant().canonical_tag as u16) == Some(SignerClass::KnownUser),
        named: None,
        multi_sig: None,
        broadcaster: None,
        step,
    };
    Ok(Plan { chain, time_ms: nonce, sub_ms_ns: 0, bundles: vec![], actions: vec![action] })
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

fn modify(value: Option<bool>) -> Vec<u8> {
    L1Action::EvmUserModify { using_big_blocks: value }.encode(ContainerMode::Map).unwrap()
}

#[test]
fn ee_gates_even_an_absent_choice_and_leaves_the_contract_switch_alone() {
    let chain = ChainName::Mainnet;
    let (mut l, listed) = setup(chain);
    l.settings.big_block_users.insert(OWNER);
    let mut expected = L1ToEvm::sample();
    l.l1_to_evm = Some(expected.clone());
    for (i, enabled) in [false, true].into_iter().enumerate() {
        let begin = 1 + i as u64 * 7;
        for (offset, signer) in [[1; 20], [2; 20], listed].into_iter().enumerate() {
            let action = GlobalVote::ee(enabled).encode(ContainerMode::Map).unwrap();
            assert_eq!(submit(&mut l, chain, begin + offset as u64, signer, action).unwrap(), APPLIED);
            if signer == listed {
                expected.enabled = enabled;
            }
            l = Ledgers::decode(chain, &l.encode()).unwrap();
            assert_eq!(l.l1_to_evm.as_ref(), Some(&expected));
        }
        let result = if enabled { APPLIED } else { ActionResult::Rejected(TAG_NO_EVM) };
        for (offset, value) in [None, Some(false), Some(true)].into_iter().enumerate() {
            assert_eq!(submit(&mut l, chain, begin + 3 + offset as u64, OWNER, modify(value)).unwrap(), result);
            assert_eq!(l.settings.big_block_users.contains(&OWNER), !enabled || value != Some(false));
        }
        assert_eq!(submit(&mut l, chain, begin + 6, OWNER, request(1)).unwrap(), ActionResult::Rejected(0x91));
    }
}

#[test]
fn first_ee_vote_for_false_records_the_switch_and_preserves_the_stop() {
    let chain = ChainName::Testnet;
    let (mut l, listed) = setup(chain);
    l.freeze.withdrawals_stopped = true;
    assert!(l.l1_to_evm.is_none());
    for (i, signer) in [listed, [1; 20], [2; 20]].into_iter().enumerate() {
        let action = GlobalVote::ee(false).encode(ContainerMode::Map).unwrap();
        assert_eq!(submit(&mut l, chain, i as u64 + 1, signer, action).unwrap(), APPLIED);
        assert_eq!(l.l1_to_evm.is_some(), i == 2);
    }
    l = Ledgers::decode(chain, &l.encode()).unwrap();
    assert_eq!(l.l1_to_evm, Some(L1ToEvm { usdc_stopped: true, ..Default::default() }));
    assert_eq!(submit(&mut l, chain, 4, OWNER, modify(None)).unwrap(), ActionResult::Rejected(TAG_NO_EVM));
}

#[test]
fn only_a_present_choice_creates_a_checkpoint_row() {
    use node115_abci::state::named_checkpoint_typed::decode_named_checkpoint;
    use node115_abci::state::state_records::User;
    use node115_abci::state::state_scalars::{EXCHANGE_SCALARS, Scalar};

    let signer = state_orders::address("B");
    let at = EXCHANGE_SCALARS.iter().position(|field| field.index == 38).unwrap();
    for enabled in [false, true] {
        let mut start = decode_named_checkpoint(state_orders::START).unwrap();
        start.scalars[at] = Some(Scalar::Bool(enabled));
        start.maps.user_to_evm_state.as_mut().unwrap().remove(&User(signer));
        let mut node = state_orders::Node::new(start);
        let mut saved = None;
        for choice in [None, Some(false), Some(true), None] {
            let nonce = node.ledgers.replay.time_ms + 1_000;
            let plan = planned(&node.ledgers, ChainName::Testnet, nonce, signer, modify(choice)).unwrap();
            let expected = if enabled { APPLIED } else { ActionResult::Rejected(TAG_NO_EVM) };
            assert_eq!(node.run(plan).unwrap(), [expected]);
            let rows = node.after().maps.user_to_evm_state.unwrap();
            let actual = rows.get(&User(signer)).map(|row| row.b);
            if enabled {
                saved = choice.or(saved);
            }
            assert_eq!(actual, saved);
        }
    }
}
