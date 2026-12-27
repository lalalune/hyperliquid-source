// SPDX-License-Identifier: MIT
//! RE-004-i3913-node-fees
use super::*;
use crate::trades::{TradeTerms, Trading};
use action_wire::eip712::ChainSelector;
use action_wire::user::{ContainerMode, L1Action, SignedAction};
use node115_base::bucket_guard::BucketGuard;
use node115_fees::tiers::{BaseFeeRates, VipFeeTier};

#[test]
fn provision_signed_trial_and_restart() {
    let dir = std::env::temp_dir().join(format!(
        "hl-node-fees-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir(&dir).unwrap();
    let open = || NodeEngine::open_or_restore(ChainName::Testnet, &dir).unwrap();
    let mut engine = open();
    let nonce = 1_735_689_601_234;
    let body = L1Action::StartFeeTrial {
        perp_cross_base_rate: "0.0004",
        perp_add_base_rate: "0.0001",
        spot_cross_base_rate: "0.0006",
        spot_add_base_rate: "0.0002",
    }
    .encode(ContainerMode::Map)
    .unwrap();
    let mut signature = [1; 65];
    signature[64] = 27;
    let signed = SignedAction {
        signature,
        vault_address: None,
        action: &body,
        is_frontend: false,
        nonce,
        expires_after: None,
    };
    let user = signed
        .recover_named_signer(
            ChainSelector::Testnet,
            &node115_consensus::verification_primitives().curve,
        )
        .unwrap();
    let mut schedule = FeeSchedule {
        rates: BaseFeeRates {
            perp_cross: 0.0005,
            perp_add: 0.0002,
            spot_cross: 0.0007,
            spot_add: 0.0003,
        },
        vip_tiers: vec![VipFeeTier {
            cross: 0.0004,
            add: 0.0001,
            spot_cross: 0.0006,
            spot_add: 0.0002,
            ntl_cutoff: 1_000_000_000,
            tail: 0.5,
        }],
        mm_tiers: vec![],
        stake_discount_tiers: vec![],
        referral_discount: 0.04,
        referrer_keep: 0.1,
        destination: [8; 20],
        extra_destination_fractions: vec![([9; 20], 0.2)],
        weigh_spot_volume_double: true,
    };
    assert!(engine.provision_fee_schedule(&schedule).is_err());
    engine.ledgers.spot.user_states.entry(user).or_default();
    let terms = TradeTerms {
        fee_rates: [0.0; 2],
        quote_price: 1.0,
        fee_shares: vec![],
        fee_remainder: [0; 20],
        max_withdraw_leverage: 10,
    };
    engine.ledgers.perps.trading = Some(Trading::new(terms, BucketGuard::new(1000), BucketGuard::new(0)));
    // Reweight an existing day without changing the lifetime request budget.
    let day = node115_daycount_date::node115_date_from_ce_days(719_163 + crate::fee_tiers::day(nonce));
    {
        let mut spot = engine.spot_trades_mut();
        spot.days.insert((user, day), (0, 1020));
        spot.totals.insert(day, (1020, 1020));
        spot.volumes.insert(user, (1020, 1020));
    }
    engine.provision_fee_schedule(&schedule).unwrap();
    let before = engine.ledgers.encode();
    schedule.rates.spot_cross = f64::NAN;
    assert!(engine.provision_fee_schedule(&schedule).is_err());
    assert_eq!(before, engine.ledgers.encode());
    let block = NodeBlock {
        height: 1,
        round: 1,
        proposer_id: 0,
        tx_payload: block_actions::encode_payload(nonce, &[signed]).unwrap(),
        evm_kvs_writes: vec![],
    };
    let root = engine.apply_block(block).unwrap();
    assert_eq!(engine.last_action_results(), [ActionResult::Applied]);
    let json = engine.user_fees_json(&user).unwrap();
    let f: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(f["trial"]["endTimestamp"], 1_736_899_200_000u64);
    assert_eq!(f["userCrossRate"], "0.0004");
    assert_eq!(f["dailyUserVlm"][14]["userCross"], "20.4");
    assert_eq!(f["dailyUserVlm"][14]["exchange"], "20.4");
    let limit: serde_json::Value = serde_json::from_str(&engine.user_rate_limit_json(&user)).unwrap();
    assert_eq!(limit["cumVlm"], "10.2");
    assert_eq!(f["feeSchedule"]["cross"], "0.0005");
    assert!(f["nextTrialAvailableTimestamp"].is_null());
    engine.persist_checkpoint().unwrap();
    drop(engine);
    let restored = open();
    assert_eq!(restored.abci_state_root(), root);
    assert_eq!(restored.user_fees_json(&user).unwrap(), json);
    drop(restored);
    std::fs::remove_dir_all(dir).unwrap();
}
