//! The synthetic envelopes carry independently interpreted #115 reader and
//! writer values. All original sentinel fixints are replaced before decoding.
use std::collections::BTreeSet;
use std::sync::LazyLock;

use node115_abci::state::{
    named_checkpoint::{CheckpointField as Field, encode_named_checkpoint},
    named_checkpoint_typed::{
        Error, Hcm, NamedCheckpoint, Restriction, decode_named_checkpoint,
        exchange::Side,
        exchange_misc::{AccountType, OracleSource},
    },
    state_file::{EXCHANGE_FIELDS, LOCUS_FIELDS, StateFileError, read_state_file},
    state_guards::GuardError,
    state_records::{Address, User},
    state_scalars::{EXCHANGE_SCALARS, Scalar},
};

const BASE_POPULATED: &[u8] = include_bytes!(
    "../../../research/work-items/RE-009-node115-abci-typed-checkpoint/populated.rmp"
);
const BASE_ALTERNATE: &[u8] = include_bytes!(
    "../../../research/work-items/RE-009-node115-abci-typed-checkpoint/alternate.rmp"
);
const REPLAY: &str =
    include_str!("../../../research/work-items/RE-009-node115-abci-typed-checkpoint/replay.tsv");

// Each additional independently replayed group supplies the two field
// values only. Keep the original writer envelopes intact as evidence.
struct Supplemental {
    field: Field,
    populated: &'static [u8],
    alternate: &'static [u8],
    assign: fn(&mut NamedCheckpoint, &NamedCheckpoint),
}

const SUPPLEMENTAL: &[Supplemental] = &[
    Supplemental {
        field: exchange(1),
        populated: include_bytes!(
            "../../../research/work-items/RE-009-node115-abci-perp-checkpoint/populated-1.rmp"
        ),
        alternate: include_bytes!(
            "../../../research/work-items/RE-009-node115-abci-perp-checkpoint/alternate-1.rmp"
        ),
        assign: |a, b| a.perp_dexs = b.perp_dexs.clone(),
    },
    Supplemental {
        field: exchange(2),
        populated: include_bytes!(
            "../../../research/work-items/RE-009-node115-abci-spot-checkpoint/populated-2.rmp"
        ),
        alternate: include_bytes!(
            "../../../research/work-items/RE-009-node115-abci-spot-checkpoint/alternate-2.rmp"
        ),
        assign: |a, b| a.spot_books = b.spot_books.clone(),
    },
    Supplemental {
        field: exchange(8),
        populated: include_bytes!(
            "../../../research/work-items/RE-009-node115-abci-bridge-checkpoint/populated-8.rmp"
        ),
        alternate: include_bytes!(
            "../../../research/work-items/RE-009-node115-abci-bridge-checkpoint/alternate-8.rmp"
        ),
        assign: |a, b| a.bridge2 = b.bridge2.clone(),
    },
    Supplemental {
        field: exchange(9),
        populated: include_bytes!(
            "../../../research/work-items/RE-009-node115-abci-stake-checkpoint/populated-9.rmp"
        ),
        alternate: include_bytes!(
            "../../../research/work-items/RE-009-node115-abci-stake-checkpoint/alternate-9.rmp"
        ),
        assign: |a, b| a.staking = b.staking.clone(),
    },
    Supplemental {
        field: exchange(10),
        populated: include_bytes!(
            "../../../research/work-items/RE-009-node115-abci-stake-checkpoint/populated-10.rmp"
        ),
        alternate: include_bytes!(
            "../../../research/work-items/RE-009-node115-abci-stake-checkpoint/alternate-10.rmp"
        ),
        assign: |a, b| a.c_staking = b.c_staking.clone(),
    },
    Supplemental {
        field: exchange(31),
        populated: include_bytes!(
            "../../../research/work-items/RE-009-node115-abci-hyper-checkpoint/populated-31.rmp"
        ),
        alternate: include_bytes!(
            "../../../research/work-items/RE-009-node115-abci-hyper-checkpoint/alternate-31.rmp"
        ),
        assign: |a, b| a.hyper_evm = b.hyper_evm.clone(),
    },
    Supplemental {
        field: exchange(32),
        populated: include_bytes!(
            "../../../research/work-items/RE-009-node115-abci-vote-checkpoint/populated-32.rmp"
        ),
        alternate: include_bytes!(
            "../../../research/work-items/RE-009-node115-abci-vote-checkpoint/alternate-32.rmp"
        ),
        assign: |a, b| a.vtg = b.vtg.clone(),
    },
    Supplemental {
        field: exchange(39),
        populated: include_bytes!(
            "../../../research/work-items/RE-009-node115-abci-vote-checkpoint/populated-39.rmp"
        ),
        alternate: include_bytes!(
            "../../../research/work-items/RE-009-node115-abci-vote-checkpoint/alternate-39.rmp"
        ),
        assign: |a, b| a.validator_l1_vote_tracker = b.validator_l1_vote_tracker.clone(),
    },
    Supplemental {
        field: exchange(56),
        populated: include_bytes!(
            "../../../research/work-items/RE-009-node115-abci-vote-checkpoint/populated-56.rmp"
        ),
        alternate: include_bytes!(
            "../../../research/work-items/RE-009-node115-abci-vote-checkpoint/alternate-56.rmp"
        ),
        assign: |a, b| a.lhvt = b.lhvt.clone(),
    },
    Supplemental {
        field: exchange(57),
        populated: include_bytes!(
            "../../../research/work-items/RE-009-node115-abci-vote-checkpoint/populated-57.rmp"
        ),
        alternate: include_bytes!(
            "../../../research/work-items/RE-009-node115-abci-vote-checkpoint/alternate-57.rmp"
        ),
        assign: |a, b| a.advt = b.advt.clone(),
    },
    Supplemental {
        field: exchange(41),
        populated: include_bytes!(
            "../../../research/work-items/RE-009-node115-abci-timers-checkpoint/populated-41.rmp"
        ),
        alternate: include_bytes!(
            "../../../research/work-items/RE-009-node115-abci-timers-checkpoint/alternate-41.rmp"
        ),
        assign: |a, b| a.action_delayer = b.action_delayer.clone(),
    },
    Supplemental {
        field: exchange(53),
        populated: include_bytes!(
            "../../../research/work-items/RE-009-node115-abci-timers-checkpoint/populated-53.rmp"
        ),
        alternate: include_bytes!(
            "../../../research/work-items/RE-009-node115-abci-timers-checkpoint/alternate-53.rmp"
        ),
        assign: |a, b| a.priority_tracker = b.priority_tracker.clone(),
    },
    Supplemental {
        field: locus(1),
        populated: include_bytes!(
            "../../../research/work-items/RE-009-node115-abci-clearing-checkpoint/locus-populated-1.rmp"
        ),
        alternate: include_bytes!(
            "../../../research/work-items/RE-009-node115-abci-clearing-checkpoint/locus-alternate-1.rmp"
        ),
        assign: |a, b| a.locus.cls = b.locus.cls.clone(),
    },
    Supplemental {
        field: locus(2),
        populated: include_bytes!(
            "../../../research/work-items/RE-009-node115-abci-spot-clearing-checkpoint/locus-populated-2.rmp"
        ),
        alternate: include_bytes!(
            "../../../research/work-items/RE-009-node115-abci-spot-clearing-checkpoint/locus-alternate-2.rmp"
        ),
        assign: |a, b| a.locus.scl = b.locus.scl.clone(),
    },
    Supplemental {
        field: locus(3),
        populated: include_bytes!(
            "../../../research/work-items/RE-009-node115-abci-fees-checkpoint/populated-locus-3.rmp"
        ),
        alternate: include_bytes!(
            "../../../research/work-items/RE-009-node115-abci-fees-checkpoint/alternate-locus-3.rmp"
        ),
        assign: |a, b| a.locus.ftr = b.locus.ftr.clone(),
    },
    Supplemental {
        field: locus(8),
        populated: include_bytes!(
            "../../../research/work-items/RE-009-node115-abci-fees-checkpoint/populated-locus-8.rmp"
        ),
        alternate: include_bytes!(
            "../../../research/work-items/RE-009-node115-abci-fees-checkpoint/alternate-locus-8.rmp"
        ),
        assign: |a, b| a.locus.blp = b.locus.blp.clone(),
    },
    Supplemental {
        field: locus(4),
        populated: include_bytes!(
            "../../../research/work-items/RE-009-node115-abci-accounts-checkpoint/populated-locus-4.rmp"
        ),
        alternate: include_bytes!(
            "../../../research/work-items/RE-009-node115-abci-accounts-checkpoint/alternate-locus-4.rmp"
        ),
        assign: |a, b| a.locus.ust = b.locus.ust.clone(),
    },
    Supplemental {
        field: locus(12),
        populated: include_bytes!(
            "../../../research/work-items/RE-009-node115-abci-accounts-checkpoint/populated-locus-12.rmp"
        ),
        alternate: include_bytes!(
            "../../../research/work-items/RE-009-node115-abci-accounts-checkpoint/alternate-locus-12.rmp"
        ),
        assign: |a, b| a.locus.vlt = b.locus.vlt.clone(),
    },
    Supplemental {
        field: locus(10),
        populated: include_bytes!(
            "../../../research/work-items/RE-009-node115-abci-controls-checkpoint/populated-locus-10.rmp"
        ),
        alternate: include_bytes!(
            "../../../research/work-items/RE-009-node115-abci-controls-checkpoint/alternate-locus-10.rmp"
        ),
        assign: |a, b| a.locus.ctr = b.locus.ctr.clone(),
    },
    Supplemental {
        field: locus(11),
        populated: include_bytes!(
            "../../../research/work-items/RE-009-node115-abci-controls-checkpoint/populated-locus-11.rmp"
        ),
        alternate: include_bytes!(
            "../../../research/work-items/RE-009-node115-abci-controls-checkpoint/alternate-locus-11.rmp"
        ),
        assign: |a, b| a.locus.uac = b.locus.uac.clone(),
    },
];
const EXTRA_REPLAYS: &[&str] = &[
    include_str!("../../../research/work-items/RE-009-node115-abci-perp-checkpoint/replay.tsv"),
    include_str!("../../../research/work-items/RE-009-node115-abci-spot-checkpoint/replay.tsv"),
    include_str!("../../../research/work-items/RE-009-node115-abci-bridge-checkpoint/replay.tsv"),
    include_str!("../../../research/work-items/RE-009-node115-abci-stake-checkpoint/replay.tsv"),
    include_str!("../../../research/work-items/RE-009-node115-abci-hyper-checkpoint/replay.tsv"),
    include_str!("../../../research/work-items/RE-009-node115-abci-vote-checkpoint/replay.tsv"),
    include_str!("../../../research/work-items/RE-009-node115-abci-timers-checkpoint/replay.tsv"),
    include_str!("../../../research/work-items/RE-009-node115-abci-clearing-checkpoint/replay.tsv"),
    include_str!(
        "../../../research/work-items/RE-009-node115-abci-spot-clearing-checkpoint/replay.tsv"
    ),
    include_str!("../../../research/work-items/RE-009-node115-abci-fees-checkpoint/replay.tsv"),
    include_str!("../../../research/work-items/RE-009-node115-abci-accounts-checkpoint/replay.tsv"),
    include_str!("../../../research/work-items/RE-009-node115-abci-controls-checkpoint/replay.tsv"),
];

fn fixture(original: &[u8], alternate: bool) -> Vec<u8> {
    let mut result = original.to_vec();
    for (i, row) in SUPPLEMENTAL.iter().enumerate() {
        assert!(!SUPPLEMENTAL[..i].iter().any(|prev| prev.field == row.field));
        let state = read_state_file(&result).unwrap();
        let (sentinel, tag) = match row.field {
            Field::Exchange { slot, .. } => (state.exchange.fields[slot], slot as u8 + 15),
            Field::Locus { index, .. } => (state.locus.fields[index], index as u8),
        };
        assert_eq!(sentinel.unwrap(), &[tag]);
        let raw = if alternate {
            row.alternate
        } else {
            row.populated
        };
        result = replace(&result, row.field, raw);
    }
    result
}

fn populated() -> &'static [u8] {
    static FRAME: LazyLock<Vec<u8>> = LazyLock::new(|| fixture(BASE_POPULATED, false));
    &FRAME
}

fn alternate() -> &'static [u8] {
    static FRAME: LazyLock<Vec<u8>> = LazyLock::new(|| fixture(BASE_ALTERNATE, true));
    &FRAME
}

fn hex(text: &str) -> Vec<u8> {
    assert!(text.len().is_multiple_of(2));
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

const fn exchange(slot: usize) -> Field {
    Field::Exchange {
        slot,
        key: EXCHANGE_FIELDS[slot],
    }
}

const fn locus(index: usize) -> Field {
    Field::Locus {
        index,
        key: LOCUS_FIELDS[index],
    }
}

fn replace(bytes: &[u8], target: Field, replacement: &[u8]) -> Vec<u8> {
    let state = read_state_file(bytes).unwrap();
    encode_named_checkpoint(|field, out| {
        let value = match field {
            _ if target == field => replacement,
            Field::Exchange { slot, .. } => state.exchange.fields[slot].unwrap(),
            Field::Locus { index, .. } => state.locus.fields[index].unwrap(),
        };
        out.extend_from_slice(value);
        Ok::<_, ()>(())
    })
    .unwrap()
}

fn splice(bytes: &[u8], old: &[u8], new: &[u8]) -> Vec<u8> {
    let at = bytes.windows(old.len()).position(|v| v == old).unwrap();
    let mut out = bytes.to_vec();
    out.splice(at..at + old.len(), new.iter().copied());
    out
}

#[test]
fn writer_frames_and_explicit_boundary() {
    assert_eq!(
        populated(),
        include_bytes!(
            "../../../research/work-items/RE-009-node115-abci-named-checkpoint/populated.rmp"
        )
    );
    assert_eq!(
        alternate(),
        include_bytes!(
            "../../../research/work-items/RE-009-node115-abci-named-checkpoint/alternate.rmp"
        )
    );
    // The native file reader can leave a tail. The strict API requires
    // exactly one writer frame.
    let mut trailing = alternate().to_vec();
    trailing.push(0);
    assert!(decode_named_checkpoint(&trailing).is_err());
    for bytes in [populated(), alternate()] {
        let state = decode_named_checkpoint(bytes).unwrap();
        assert_eq!(state.guards.count(), 7);
        assert_eq!(state.records.count(), 7);
        assert_eq!(state.maps.count(), 5);
        assert_eq!(state.trackers.count(), 4);
        assert_eq!(SUPPLEMENTAL.len(), 20);
        assert_eq!(state.encode().unwrap(), bytes);
        // A decoded value must outlive the temporary input allocation.
        let independent = {
            let temporary = Vec::from(bytes);
            decode_named_checkpoint(&temporary).unwrap()
        };
        assert_eq!(independent, state);
        for row in SUPPLEMENTAL {
            assert!(decode_named_checkpoint(&replace(bytes, row.field, &[0xc3])).is_err());
        }
    }
    for previous in [BASE_POPULATED, BASE_ALTERNATE] {
        assert!(decode_named_checkpoint(previous).is_err());
    }
}

#[test]
fn all_known_groups_reencoded_after_replacement() {
    let mut first = decode_named_checkpoint(populated()).unwrap();
    let second = decode_named_checkpoint(alternate()).unwrap();
    for row in SUPPLEMENTAL {
        (row.assign)(&mut first, &second);
    }
    first.locus = second.locus;
    first.scalars = second.scalars;
    first.times = second.times;
    first.guards = second.guards;
    first.auctions = second.auctions;
    first.records = second.records;
    first.maps = second.maps;
    first.trackers = second.trackers;
    first.agent_tracker = second.agent_tracker;
    first.sub_account_tracker = second.sub_account_tracker;
    first.spot_twap_tracker = second.spot_twap_tracker;
    first.validator_l1_stream_tracker = second.validator_l1_stream_tracker;
    first.msc = second.msc;
    assert_eq!(first.encode().unwrap(), alternate());
}

#[test]
fn interpreted_field_values_wrong_types_and_normalized_inputs() {
    let mut rows = BTreeSet::new();
    let mut changed = 0;
    for replay in std::iter::once(REPLAY).chain(EXTRA_REPLAYS.iter().copied()) {
        for line in replay.lines().skip(1) {
            let cells: Vec<_> = line.split('\t').collect();
            let bytes = match cells[0] {
                "populated" => populated(),
                "alternate" => alternate(),
                _ => panic!("fixture"),
            };
            let frame = read_state_file(bytes).unwrap();
            let index = cells[2].parse().unwrap();
            assert!(rows.insert((cells[0], cells[1], index)));
            let (field, name, raw) = match cells[1] {
                "locus" => (locus(index), LOCUS_FIELDS[index], frame.locus.fields[index]),
                "exchange" => (
                    exchange(index),
                    EXCHANGE_FIELDS[index],
                    frame.exchange.fields[index],
                ),
                _ => panic!("scope"),
            };
            assert_eq!(cells[3], name);
            let last = cells.len() - 3;
            let (input, encoded, refused) =
                (hex(cells[last]), hex(cells[last + 1]), hex(cells[last + 2]));
            assert_eq!(raw.unwrap(), encoded);
            let wrong = replace(bytes, field, &refused);
            let error = decode_named_checkpoint(&wrong).unwrap_err();
            assert!(
                matches!(error, Error::Locus(key, _) | Error::Exchange(key, _) if key == name)
                    || (field == exchange(58) && matches!(error, Error::ExchangeMisc(_))),
                "{field:?}: {error}"
            );
            if input != encoded {
                // Input accepted in isolation by #115. Strict named mode
                // requires the actual spelling emitted by the writer.
                let noncanonical = replace(bytes, field, &input);
                assert!(decode_named_checkpoint(&noncanonical).is_err(), "{field:?}");
                changed += 1;
            }
        }
    }
    assert_eq!((rows.len(), changed), (148, 105));
}

#[test]
fn values_keep_clock_width_nan_payload_set_order_and_sparse_defaults() {
    let first = decode_named_checkpoint(populated()).unwrap();
    assert_eq!(first.locus.ctx.hardfork.version, 12);
    assert_eq!(first.locus.ctx.height, 14);
    assert_eq!(first.locus.ctx.tx_index, None);
    assert_eq!(first.locus.ctx.prev_time.nanos, 123456000);
    assert_eq!(first.locus.hcm, Hcm::Enabled);
    assert_eq!(first.locus.pmu, u64::MAX);
    assert!(first.locus.msc.scri);
    assert_eq!(first.locus.msc.apw.0, (-0.0f64).to_bits());
    let restrictions = &first.locus.ua_r[&User([0xab; 20])];
    assert_eq!(restrictions.len(), 8);
    assert_eq!(restrictions.first(), Some(&Restriction::Perp(1)));
    assert_eq!(restrictions.last(), Some(&Restriction::AllBoleTokens));
    assert!(first.locus.qus.contains(&User([1; 20])));
    assert!(
        first
            .records
            .disabled_precompiles
            .unwrap()
            .contains(&Address([2; 20]))
    );
    assert_eq!(first.auctions[0].unwrap().unwrap().end_gas_wei, Some(8));
    assert_eq!(first.auctions[1].unwrap().unwrap().end_gas_wei, None);
    assert_eq!(first.auctions[2], Some(None));
    assert_eq!(
        first.maps.user_to_scheduled_cancel.unwrap()[&User([2; 20])].n,
        0
    );
    let second = decode_named_checkpoint(alternate()).unwrap();
    assert_eq!(second.locus.ctx.tx_index, Some(0x8888));
    assert_eq!(second.locus.ctx.time.nanos, 1123456789);
    assert_eq!(second.locus.ctx.prev_time.packed_date >> 13, -1);
    assert_eq!(second.scalars[0], Some(Scalar::F64(0x7ff0_0000_0000_0001)));
    assert_eq!(second.times[2].unwrap().date.year, 10000);
    let rows = second.maps.user_to_evm_state.unwrap();
    assert_eq!(rows[&User([1; 20])].g, 1);
    assert_eq!(rows[&User([2; 20])].t, 2);
    assert!(rows[&User([3; 20])].b);
    assert_eq!(rows[&User([4; 20])].clock.nanoseconds, 678000000);
}

#[test]
fn strict_frame_order_aliases_aux_and_no_trailing_bytes() {
    let mut missing = splice(populated(), b"\xa3pmn\x18", b"");
    missing[12] -= 1;
    assert!(read_state_file(&missing).is_ok());
    assert_eq!(
        decode_named_checkpoint(&missing),
        Err(Error::NonCanonicalFrame)
    );
    for changed in [
        splice(populated(), b"\xa3aux\x90", b"\xa3aux\x91\xc0"),
        splice(populated(), b"\xa3aux", b"\xa3foo"),
        splice(
            populated(),
            b"\xa3chn\xa7Testnet\xa3pdl\xc2",
            b"\xa3pdl\xc2\xa3chn\xa7Testnet",
        ),
        splice(populated(), b"\xadhip3_no_cross", b"\xb2hip3_isolated_only"),
        splice(populated(), b"\xa3pmn", &[55]),
        splice(populated(), b"\xa3pmn", b"\xd9\x03pmn"),
        splice(
            populated(),
            b"\x81\xa8exchange",
            b"\x82\xa1x\xc0\xa8exchange",
        ),
        [populated(), &[0xc0]].concat(),
    ] {
        assert!(read_state_file(&changed).is_ok());
        assert_eq!(
            decode_named_checkpoint(&changed),
            Err(Error::NonCanonicalFrame)
        );
    }
    let duplicate = splice(populated(), b"\xa3pmn", b"\xa3pmi");
    assert!(matches!(
        decode_named_checkpoint(&duplicate),
        Err(Error::Frame(StateFileError::Duplicate { field: "pmi", .. }))
    ));
}

#[test]
fn every_truncation_and_corrupt_nested_values_fail() {
    for end in 0..populated().len() {
        assert!(
            decode_named_checkpoint(&populated()[..end]).is_err(),
            "prefix {end}"
        );
    }
    let truncated = splice(populated(), b"\xa4scri", b"\xa3scr");
    assert_eq!(
        decode_named_checkpoint(&truncated),
        Err(Error::Locus("msc", GuardError::MissingField("scri")))
    );
    for changed in [
        splice(populated(), b"\xa7version", b"\xa7versioN"),
        splice(populated(), b"\xadbucket_millis", b"\xadbucket_milliS"),
        splice(populated(), b"2024-02-29", b"2024-02-30"),
        splice(
            populated(),
            b"\xadbucket_millis\x06",
            b"\xadbucket_millis\x00",
        ),
        replace(populated(), exchange(37), &hex("cbbff0000000000000")),
        replace(populated(), exchange(7), &[0xdc, 0xff, 0xff]),
        replace(populated(), exchange(1), &[0xc1]),
    ] {
        assert!(decode_named_checkpoint(&changed).is_err());
    }
    let row = [vec![0x92, 0xc4, 20], vec![3; 20], vec![0xa1, b'a']].concat();
    let duplicate = [vec![0x92], row.clone(), row].concat();
    assert_eq!(
        decode_named_checkpoint(&replace(populated(), exchange(19), &duplicate)),
        Err(Error::Exchange(
            "user_to_display_name",
            GuardError::DuplicateKey
        ))
    );
}

#[test]
fn mutable_values_obey_type_and_duration_constraints() {
    let first = decode_named_checkpoint(populated()).unwrap();
    for (i, field) in EXCHANGE_SCALARS.iter().enumerate() {
        let mut state = first.clone();
        state.scalars[i] = None;
        assert_eq!(
            state.encode(),
            Err(Error::InvalidValue(exchange(field.index)))
        );
    }
    let mut edited = first.clone();
    edited.scalars[0] = Some(Scalar::Bool(true));
    assert_eq!(edited.encode(), Err(Error::InvalidValue(exchange(12))));
    let mut edited = first.clone();
    edited.guards.err_dur.as_mut().unwrap().err_duration = f64::INFINITY.to_bits();
    assert_eq!(edited.encode(), Err(Error::InvalidValue(exchange(11))));
    let mut edited = first;
    edited.locus.ctx.time.nanos = 2_000_000_000;
    assert_eq!(edited.encode(), Err(Error::InvalidValue(locus(0))));
}

#[test]
fn insertion_order_sparse_agent_records_and_nested_sets() {
    let state = decode_named_checkpoint(populated()).unwrap();
    let a = &state.agent_tracker;
    let main = &a.user_to_main_agent.0;
    assert_eq!((main[0].0, main[1].0), (User([4; 20]), User([1; 20])));
    assert_eq!(main[0].1.valid_until.unwrap().nanoseconds, 678_000_000);
    assert_eq!(main[1].1.valid_until, None);
    assert_eq!(main[1].1.address, User([2; 20]));
    let extra = &a.user_to_extra_agents.0[0].1;
    assert_eq!(
        extra
            .iter()
            .map(|r| (r.name.as_str(), r.valid_until.is_some()))
            .collect::<Vec<_>>(),
        [("a", false), ("", true), ("both", true), ("", false)]
    );
    assert_eq!(a.address_to_nonce_set.0[0].1, BTreeSet::from([4, 5, 6]));
    let removals = &a.user_to_pending_agent_removals.0[0].1.0;
    assert_eq!(
        removals
            .iter()
            .map(|(user, time)| (user.0[0], time.date.year))
            .collect::<Vec<_>>(),
        [(6, 1970), (6, 2024), (9, 2024)]
    );
    let accounts = &state.sub_account_tracker;
    let users = &accounts.user_to_sub_accounts.0;
    assert_eq!((users[0].0, users[1].0), (User([3; 20]), User([2; 20])));
    assert!(users[1].1.is_empty());
    assert_eq!(users[0].1[0].name, "name");
    assert_eq!(
        (users[0].1[0].sub_account, users[0].1[0].master),
        accounts.sub_account_to_master.0[0]
    );
}

#[test]
fn twap_heap_order_and_all_four_combinations_of_sparse_flags() {
    let state = decode_named_checkpoint(populated()).unwrap();
    let twap = &state.spot_twap_tracker;
    let heap = &twap.running_heap.0;
    assert_eq!(heap[0].next_slice_time.date.year, 1970);
    assert_eq!(
        heap.iter()
            .map(|r| (r.user.0[0], r.twap_id))
            .collect::<Vec<_>>(),
        [(2, 3), (4, 5), (4, 1), (7, 1), (5, 3), (6, 2)]
    );
    let running = &twap.user_to_id_to_state[&User([1; 20])];
    let waiting = &twap.user_to_id_to_waiting[&User([2; 20])];
    assert_eq!(running[&1].t, 8);
    assert_eq!(running[&1].next_slice_time.nanoseconds, 678_000_000);
    assert!(waiting[&1].trigger.a);
    assert!(!waiting[&2].trigger.a);
    for (s, r, upper_r, side, sp) in [
        (&running[&1].schedule, true, true, Side::B, Some(2)),
        (&running[&2].schedule, false, true, Side::A, None),
        (&waiting[&1].schedule, true, false, Side::B, Some(1)),
        (&waiting[&2].schedule, false, false, Side::A, None),
    ] {
        assert_eq!(
            (s.r, s.upper_r, s.side, s.sp.map(|p| p.0.get())),
            (r, upper_r, side, sp)
        );
        assert_eq!(s.duration.0, 1.0f64.to_bits());
    }
}

#[test]
fn nested_rate_stream_and_the_other_misc_record() {
    let state = decode_named_checkpoint(populated()).unwrap();
    let rate = &state.validator_l1_stream_tracker.risk_free_rate;
    assert_eq!(rate.values[&User([5; 20])].value.0, 2.0f64.to_bits());
    assert_eq!(rate.median.unwrap().0, 3.0f64.to_bits());
    assert_eq!(rate.bucket.bucket_millis.get(), 2);
    let msc = &state.msc;
    assert_eq!(msc.uta[&[2; 20]], (4, AccountType::Technical));
    assert_eq!(msc.uta[&[3; 20]], (8, AccountType::Treasury));
    assert_eq!(msc.sgd.unwrap().to_bits(), (-0.0f64).to_bits());
    assert_eq!(msc.mou.source, OracleSource::ReferenceOracle);
    assert_eq!(msc.mou.updates[2][1].1.raw(), 6);
    assert_eq!(msc.vpv[&[7; 20]].version, None);
    assert_eq!(msc.vpv[&[9; 20]].version, Some([8; 20]));
    let other = decode_named_checkpoint(alternate()).unwrap();
    assert!(
        other
            .validator_l1_stream_tracker
            .risk_free_rate
            .median
            .is_none()
    );
    assert_eq!(other.msc.mou.source, OracleSource::Oracle);
    assert_eq!(other.msc.sgd, None);
    assert_eq!(other.msc.sog.last_bucket, 10_512_000);
    assert_eq!(other.msc.aci.get(), 1000);
}

#[test]
fn invalid_updated_maps_heaps_and_ordered_sets_fail_closed() {
    let mut state = decode_named_checkpoint(populated()).unwrap();
    let rows = &mut state.sub_account_tracker.user_to_sub_accounts.0;
    rows.push(rows[0].clone());
    assert_eq!(state.encode(), Err(Error::InvalidValue(exchange(6))));
    let mut state = decode_named_checkpoint(populated()).unwrap();
    state.spot_twap_tracker.running_heap.0.swap(0, 1);
    assert_eq!(state.encode(), Err(Error::InvalidValue(exchange(18))));
    let mut state = decode_named_checkpoint(populated()).unwrap();
    state.agent_tracker.user_to_pending_agent_removals.0[0]
        .1
        .0
        .swap(0, 1);
    assert_eq!(state.encode(), Err(Error::InvalidValue(exchange(3))));
    for nonces in [[4, 4, 5], [6, 4, 5]] {
        let changed = splice(
            populated(),
            &[0x93, 4, 5, 6],
            &[0x93, nonces[0], nonces[1], nonces[2]],
        );
        assert_eq!(
            decode_named_checkpoint(&changed),
            Err(Error::NonCanonical(exchange(3)))
        );
    }
}

#[test]
fn nested_exchange_boundaries_match_both_writers_and_stay_scoped() {
    const BOUNDARIES: &str = include_str!(
        "../../../research/work-items/RE-009-node115-abci-typed-checkpoint/boundaries.tsv"
    );
    let mut counts = [0; 3];
    let mut seen = BTreeSet::new();
    let original = decode_named_checkpoint(populated()).unwrap();
    for line in BOUNDARIES.lines().skip(1) {
        let [slot, case, outcome, left, tag, raw, written]: [&str; 7] =
            line.split('\t').collect::<Vec<_>>().try_into().unwrap();
        let slot = slot.parse::<usize>().unwrap();
        let field = exchange(slot);
        assert!(seen.insert((slot, case)));

        // A raw value here is either refused by #115, reaches the nonce
        // invariant, or is rewritten by both named writers. Our local strict
        // API must reject each one at this field without panicking.
        assert_ne!(raw, written);
        let candidate = replace(populated(), field, &hex(raw));
        let error = decode_named_checkpoint(&candidate).unwrap_err();
        assert!(
            matches!(error, Error::Exchange(name, _) if name == EXCHANGE_FIELDS[slot])
                || matches!(error, Error::NonCanonical(bad) | Error::InvalidValue(bad) if bad == field)
                || (slot == 58 && matches!(error, Error::ExchangeMisc(_))),
            "slot {slot} {case} failed at {error}"
        );

        match outcome {
            "ok" => {
                counts[0] += 1;
                assert_eq!((left, tag), ("0", ""));
                let expected = replace(populated(), field, &hex(written));
                let result = decode_named_checkpoint(&expected)
                    .unwrap_or_else(|e| panic!("slot {slot} {case} emitted value: {e}"));
                let mut rebuilt = original.clone();
                match slot {
                    3 => rebuilt.agent_tracker = result.agent_tracker,
                    6 => rebuilt.sub_account_tracker = result.sub_account_tracker,
                    18 => rebuilt.spot_twap_tracker = result.spot_twap_tracker,
                    48 => rebuilt.validator_l1_stream_tracker = result.validator_l1_stream_tracker,
                    58 => rebuilt.msc = result.msc,
                    _ => panic!("unexpected slot"),
                }
                assert_eq!(rebuilt.encode().unwrap(), expected, "{case}");
            }
            "error" => {
                counts[1] += 1;
                assert!(tag.parse::<u8>().is_ok());
                assert_eq!(written, "-");
            }
            "invariant" => {
                counts[2] += 1;
                assert_eq!(slot, 3);
                assert!(left.parse::<usize>().unwrap() > 0);
                assert_eq!((tag, written), ("", "-"));
            }
            _ => panic!("unexpected outcome {outcome}"),
        }
    }
    assert_eq!(counts, [35, 45, 5]);
}
