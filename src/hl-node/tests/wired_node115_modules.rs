use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};

use hl_node::global_constants::AwsName;
use hl_node::node115_abci::state::save_link::{
    ABCI_LINK_STATE_TAG, SaveLinkInner, SaveLinkResult, SaveLinkRuntime, save_and_link_state,
};
use hl_node::node115_evm_scaled_precompile_selector::scaled_precompile;
use hl_node::node115_info_request_value::{InfoRequest, RequestValue, to_value};
use hl_node::node115_latency_pair::{capped_pair, uncapped_pair};
use hl_node::node115_packed_date_difference::{Words, difference};
use hl_node::node115_portfolio_split_entries::split;
use hl_node::node115_raw_hex_decoder::decode_hex;
use hl_node::node115_scheduled_factor::factor_bits;
use hl_node::node115_slice20_equal::records_equal;
use hl_node::node115_sponge_permutation::permute;
use hl_node::node115_sub256_borrow::subtract;
use hl_node::node115_varint_size_state::{count_u32, count_u64};

static SAVE_LINK_LOGGED_HEIGHT: AtomicU64 = AtomicU64::new(0);

struct DummySaveLink;

impl SaveLinkRuntime for DummySaveLink {
    type State = u64;
    type Error = &'static str;

    fn state_height(state: &Self::State) -> u64 {
        *state
    }

    fn periodic_fln_and_dir(height: u64) -> (String, String) {
        (
            format!("hl/data/periodic_abci_states/{height}.rmp"),
            "hl/data/periodic_abci_states".to_string(),
        )
    }

    fn resolve_state_tag(tag: &&str) -> String {
        assert_eq!(*tag, ABCI_LINK_STATE_TAG);
        "hl/data/abci_state.rmp".to_string()
    }

    fn run_save_closure(
        state: &&Self::State,
        slot: &mut u64,
        periodic_fln: &String,
        mode: u32,
    ) -> SaveLinkResult {
        *slot = **state;
        assert_eq!(mode, 1);
        SaveLinkResult {
            primary: periodic_fln.clone(),
            inner: SaveLinkInner {
                secondary: "ok".to_string(),
                meta: **state,
            },
        }
    }

    fn ensure_dir_exists(_dir: &str) -> Result<(), Self::Error> {
        Ok(())
    }

    fn link_file(_periodic_fln: &str, _fln: &str) -> Result<(), Self::Error> {
        Ok(())
    }

    fn log_linked_state(_desc: &str, _periodic_fln: &String, _fln: &String, height: u64) {
        SAVE_LINK_LOGGED_HEIGHT.store(height, Ordering::SeqCst);
    }
}

#[test]
fn wired_node115_recovered_modules_pass_positive_and_negative_controls() {
    // 1. global-constants AwsName::is_scratch (0x1568d80..0x1568dd6)
    assert!(AwsName::ScratchDummy.is_scratch());
    assert!(AwsName::ScratchCron.is_scratch());
    assert!(!AwsName::SoloMainnet.is_scratch());

    // 2. node115-abci state::save_link (0x22ed1f0..0x22ed70a)
    let state_height = 42u64;
    let state_ref = &state_height;
    let saved = save_and_link_state::<DummySaveLink>(&state_ref, "checkpoint");
    assert_eq!(saved.inner.meta, 42);
    assert_eq!(SAVE_LINK_LOGGED_HEIGHT.load(Ordering::SeqCst), 42);

    // 3. evm-rpc raw-hex-decoder
    assert_eq!(decode_hex(b"0xdeadbeef").unwrap(), vec![0xde, 0xad, 0xbe, 0xef]);
    assert!(decode_hex(b"0xZZ").is_err());
    assert!(decode_hex(b"0x123").is_err());

    // 4. l1-shared slice20-equal
    let a = [[0x11u8; 20], [0x22u8; 20]];
    let b = [[0x11u8; 20], [0x22u8; 20]];
    let c = [[0x11u8; 20], [0x23u8; 20]];
    assert!(records_equal(&a, &b));
    assert!(!records_equal(&a, &c));

    // 5. assets sub256-borrow
    let mut left = [0u8; 32];
    left[0] = 10;
    let mut right = [0u8; 32];
    right[0] = 3;
    let mut out = [0u8; 33];
    subtract(&mut left, &right, &mut out);
    assert_eq!(out[0], 7);
    assert_eq!(out[32], 0); // no borrow

    // 6. serialization varint-size-state
    let mut counter = 0u64;
    count_u32(127, &mut counter).expect("u32 varint");
    count_u64(u64::MAX, &mut counter).expect("u64 varint");
    assert!(counter > 0);
    let mut overflow = u64::MAX;
    assert!(count_u64(1, &mut overflow).is_err());

    // 7. constants scheduled-factor
    assert!(factor_bits(0).is_some());
    assert!(factor_bits(999).is_none());

    // 8. risk portfolio-split-entries
    let mut input = BTreeMap::new();
    input.insert(1u64, 50i64);
    input.insert(2u64, -25i64);
    let sp = split(input, BTreeMap::new());
    assert_eq!(sp.positive.get(&1), Some(&5000));
    assert_eq!(sp.negative.get(&2), Some(&25));

    // 9. foundation sponge-permutation (Keccak-f[1600])
    let mut st = [0u64; 25];
    permute(&mut st);
    assert_ne!(st, [0u64; 25]);

    // 10. foundation packed-date-difference + latency-pair
    let w1 = Words {
        date_word: (2026u32 << 13) | (100u32 << 4),
        seconds_word: 100,
        nanos_word: 0,
    };
    let w2 = Words {
        date_word: (2026u32 << 13) | (100u32 << 4),
        seconds_word: 40,
        nanos_word: 0,
    };
    let diff = difference(w1, w2).expect("same-day diff");
    assert_eq!(diff.seconds, 60);
    assert!(uncapped_pair(10, 5) > 0.0);
    let _cap = capped_pair(10, 5);

    // 11. evm scaled-precompile-selector (ecrecover at 0x01, unknown at 0xff)
    let mut ec_addr = [0u8; 20];
    ec_addr[19] = 1;
    assert!(scaled_precompile(&ec_addr).is_some());
    assert!(scaled_precompile(&[0xffu8; 20]).is_none());

    // 12. info-api info-request-value
    let val = to_value(&InfoRequest::SpotMeta {
        include_debug_details: false,
    });
    assert!(matches!(val, RequestValue::Object(_)));
}

#[test]
fn newly_linked_class1_mit_crates_execute_natively() {
    // node115-decimal96-normalize
    let norm = hl_node::node115_decimal96_normalize::normalize_parts(100, 0, 0, 2 << 16);
    assert_eq!(norm.observed_words(), [0, 0, 1, 0]);

    // node115-gossip-reload
    assert!(!hl_node::node115_gossip_reload::metadata_gate_opens([1, 2, 3], [1, 2, 3]));
    assert!(hl_node::node115_gossip_reload::metadata_gate_opens([1, 2, 4], [1, 2, 3]));

    // node115-ipv6-groups
    let mut cursor: &[u8] = b"2001:db8::1";
    let mut out = [0u16; 8];
    let _groups = hl_node::node115_ipv6_groups::read_groups(&mut cursor, &mut out, 8);
    assert_eq!(out[0], 0x2001);

    // node115-limb-add-family
    let mut left = [u64::MAX, 0, 0, 0];
    let _add = hl_node::node115_limb_add_family::add_with_carry(&mut left, [1, 0, 0, 0]);
    assert_eq!(left, [0, 1, 0, 0]);

    // node115-u64-key-hash
    let h1 = hl_node::node115_u64_key_hash::fresh_hash(1, 2, 42);
    let h2 = hl_node::node115_u64_key_hash::fresh_hash(1, 2, 43);
    assert_ne!(h1, h2);

    // node115-quantity-preparation
    let prep = hl_node::node115_quantity_preparation::prepare_quantity(1000).unwrap();
    assert_eq!(prep.prepared_words()[0], 5 << 16);
    assert_eq!(prep.prepared_words(), [5 << 16, 0, 1, 0]);

    // node115-symbol-prefix
    let obs = hl_node::node115_symbol_prefix::observe(b"123.45");
    assert!(!format!("{obs:?}").is_empty());

    // node115-weighted-fastfold
    let _gate = hl_node::node115_weighted_fastfold::weighted_gate(0, 10, &[1, 2], &[3, 4]);

    // node115-exchange-freeze-prelude & node115-snapshot-selectors & node115-packed-millis
    let _sel = hl_node::node115_exchange_freeze_prelude::basic(0, 0, 10, 20);
    let _adm = hl_node::node115_snapshot_selectors::worker_admission(0, 4);
    let _ms = hl_node::node115_packed_millis::convert(0, 0, 0);

    // node115-margin-row & node115-raw-threshold & node115-four-word-prefix
    let _row = hl_node::node115_margin_row::first_selected_row(10, std::num::NonZeroU8::new(2).unwrap(), 1);
    let _thr = hl_node::node115_raw_threshold::enter(1, 2, 3, 4, 5);
    let _fwp = hl_node::node115_four_word_prefix::Decoder::new(b"abcd", Some(4), 0);
}

#[test]
fn newly_linked_phase5_mit_crates_execute_natively() {
    // 1. node115-alt-chain-fields: EVM legacy tx wire field selector + short-buffer guard
    {
        use hl_node::node115_alt_chain_fields::{DecodeError, tx_legacy_wire};
        let mut out = Err(DecodeError::E1(0));
        tx_legacy_wire::read(b"gasLimit", 8, &mut out);
        assert_eq!(out, Ok(tx_legacy_wire::Field::Gas));
        tx_legacy_wire::read(b"unknownKey", 10, &mut out);
        assert_eq!(out, Ok(tx_legacy_wire::Field::Ignore));
        let mut untouched = Err(DecodeError::E2(7));
        tx_legacy_wire::read(b"gas", 99, &mut untouched);
        assert_eq!(untouched, Err(DecodeError::E2(7)));
    }

    // 2. node115-alt-trading-action-serialize: tagged Action JSON serialization
    {
        use hl_node::node115_alt_trading_action_serialize::{
            Action, to_json,
            vote_global::{SetBole, VoteGlobalAction},
        };
        let bytes = to_json(&Action::VoteGlobal(VoteGlobalAction::DD(SetBole::Pmu(3)))).expect("serialize VoteGlobal");
        assert_eq!(
            String::from_utf8(bytes).expect("utf8"),
            r#"{"type":"VoteGlobalAction","DD":{"pmu":3}}"#
        );
    }

    // 3. node115-alt-trading-first-party: L1Map Ring/Tree iteration
    {
        use hl_node::node115_alt_trading_first_party::l1_map::L1Map;
        use std::collections::VecDeque;
        let map = L1Map::Ring(VecDeque::from([(10u64, 100u64), (20, 200)]));
        let items: Vec<(u64, u64)> = match &map {
            L1Map::Ring(v) => v.iter().copied().collect(),
            L1Map::Tree(t) => t.iter().map(|(&k, &v)| (k, v)).collect(),
        };
        assert_eq!(items, vec![(10, 100), (20, 200)]);
    }

    // 4. node115-entropy-provider: constant & cache layout checks
    {
        use hl_node::node115_entropy_provider::{Caches, SEED_BYTES, SYS_GETRANDOM, UNINIT};
        let caches = Caches::new();
        assert_eq!(caches.has_getrandom, UNINIT);
        assert_eq!(caches.fd, UNINIT);
        assert_eq!(SYS_GETRANDOM, 318);
        assert_eq!(SEED_BYTES, 32);
    }

    // 5. node115-overflow-event: checked-arithmetic event recorder (0x4524e40)
    {
        use hl_node::node115_overflow_event::overflow_event::{Kind, last_site, overflow_event, reset};
        reset();
        assert!(last_site(Kind::K0).is_none());
        overflow_event(Kind::K0);
        let site = last_site(Kind::K0).expect("recorded K0 site");
        assert!(site.file.ends_with("wired_node115_modules.rs"));
        reset();
        assert!(last_site(Kind::K0).is_none());
    }

    // 6. node115-read-admission (from src/node115-l1-block-number-precompile/admission): 0x38e3b40 gas admission
    {
        use hl_node::node115_read_admission::{BASE_GAS, GAS_PER_BYTE, MAX_INPUT_LEN, input_charge};
        assert_eq!(BASE_GAS, 1000);
        assert_eq!(GAS_PER_BYTE, 33);
        assert_eq!(input_charge(10, 1330), Some(330));
        assert_eq!(input_charge(10, 1329), None);
        assert_eq!(input_charge(MAX_INPUT_LEN + 1, u64::MAX), None);
    }

    // 7. node115-vaults-field-visitors: RMP/JSON field key visitors
    {
        use hl_node::node115_vaults_field_visitors::sub_account_tracker::{
            Field, visit_bytes_json, visit_str_rmp,
        };
        assert_eq!(visit_str_rmp("user_to_sub_accounts"), Ok(Field::UserToSubAccounts));
        assert_eq!(visit_bytes_json(b"sub_account_to_master"), Ok(Field::SubAccountToMaster));
        assert_eq!(visit_str_rmp("nonexistent_field"), Ok(Field::Ignore));
    }

    // 8. ntl_share_l1 (from src/node115-risk-ntl-share/l1 -> qtys): 0x44dcf80 share math & zero-total guard
    {
        use hl_node::ntl_share_l1::{Ctx, Item, Ntl, Row, share};
        let rows = vec![Row { w: [0; 4], px: 200, z: [0; 7] }];
        let mut acc = Ntl(1_000);
        let mut c = Ctx { rows: &rows, total: &1_000, other: &0, scale: &500, acc: &mut acc };
        let mut r = &mut c;
        let (asset, sz, delta, ntl) = share(&mut r, 10_000, &Item { a: 0, b: 0, sz: -3 }).expect("Some");
        assert_eq!((asset, sz, delta.0, ntl.0, c.acc.0), (10_000, -3, 900, -600, 700));
        let mut zero_acc = Ntl(42);
        let mut zc = Ctx { rows: &rows, total: &0, other: &0, scale: &500, acc: &mut zero_acc };
        let mut zr = &mut zc;
        assert!(share(&mut zr, 0, &Item { a: 0, b: 0, sz: 1 }).is_none());
        assert_eq!(zc.acc.0, 42);
    }
}
