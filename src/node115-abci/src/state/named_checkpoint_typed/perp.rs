//! Named MessagePack `perp_dexs` (Exchange slot 1). The map arm at
//! 0x2fd8839 reads a vector of 512-byte rows. This models the emitted
//! data, without inferring in-memory layout or trading invariants.
//! See RE-009-node115-abci-perp-checkpoint for the #115 round trips.

use std::collections::{BTreeMap, BTreeSet};

use node115_checkpoint_clock_text::time_producer::DateTime;

use super::super::state_guards::GuardError;
use super::super::state_maps::epoch;
use super::super::state_records::{Value, refuse_byte};
use super::super::state_scalars::Cursor;
use super::super::state_trackers::Float;
use super::exchange::{Keys, SeqMap, TwapTracker, named_record};
use super::spot::Books;
use super::wire::{self, Encode, Writer};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PerpDexs(pub Vec<PerpDex>);

impl Value for PerpDexs {
    fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
        Vec::read(c, byte).map(Self)
    }
}

impl Encode for PerpDexs {
    fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
        self.0.encode(w)
    }
}

/// The same numeric index is used in funding tables, annotations and
/// TWAP schedules. The wire value itself does not identify a market.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Perp(pub u64);

impl Value for Perp {
    fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
        refuse_byte::<Self>(byte)?;
        u64::read(c, None).map(Self)
    }
}

impl Encode for Perp {
    fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
        self.0.encode(w)
    }
}

named_record!(PerpDex {
    books: Books = "books",
    funding_tracker: FundingTracker = "funding_tracker",
    twap_tracker: TwapTracker<Perp> = "twap_tracker",
    perp_to_annotation: BTreeMap<Perp, Annotation> = "perp_to_annotation" or BTreeMap::new(),
});

// #115 emits sorted premium keys and set members, but preserves the
// insertion order of the four other tables. Values retain binary64 bits.
named_record!(FundingTracker {
    asset_to_premiums: BTreeMap<Perp, Vec<Float>> = "asset_to_premiums",
    override_impact_usd: SeqMap<u64, Perp> = "override_impact_usd",
    default_clamp: Float = "default_clamp",
    default_impact_usd: u64 = "default_impact_usd",
    hl_only_perps: BTreeSet<Perp> = "hl_only_perps",
    use_binance_formula: bool = "use_binance_formula",
    perp_to_funding_multiplier: SeqMap<Float, Perp> = "perp_to_funding_multiplier",
    perp_to_funding_interest_rate: SeqMap<Float, Perp> = "perp_to_funding_interest_rate",
    perp_to_funding_clamp: SeqMap<Float, Perp> = "perp_to_funding_clamp",
});

// An explicit empty display name survives, unlike an empty category or
// description. Epoch times and empty keyword vectors are omitted.
named_record!(Annotation {
    last_update_time: DateTime = "l" or epoch(),
    category: String = "c" or String::new(),
    description: String = "d" or String::new(),
    display_name: Option<String> = "n" or None,
    keywords: Vec<String> = "k" or Vec::<String>::new(),
});

#[cfg(test)]
mod tests {
    use super::*;

    const POPULATED: &[u8] = include_bytes!(
        "../../../../../research/work-items/RE-009-node115-abci-perp-checkpoint/populated-1.rmp"
    );
    const ALTERNATE: &[u8] = include_bytes!(
        "../../../../../research/work-items/RE-009-node115-abci-perp-checkpoint/alternate-1.rmp"
    );

    fn encode(value: &PerpDexs) -> Result<Vec<u8>, ()> {
        let mut out = Vec::new();
        value.encode(&mut Writer(&mut out))?;
        Ok(out)
    }

    fn canonical(bytes: &[u8]) -> Option<PerpDexs> {
        let mut c = Cursor { bytes, at: 0 };
        let value = PerpDexs::read(&mut c, None).ok()?;
        (c.at == bytes.len() && encode(&value).ok()? == bytes).then_some(value)
    }

    #[test]
    fn populated_writer_preserves_ordered_tables_and_sorting() {
        let mut c = Cursor {
            bytes: POPULATED,
            at: 0,
        };
        let all = PerpDexs::read(&mut c, None).unwrap();
        assert_eq!(c.at, POPULATED.len());
        assert_eq!(encode(&all).unwrap(), POPULATED);
        let [dex] = all.0.as_slice() else {
            panic!("expected a single DEX")
        };
        let book = &dex.books.0[0];
        assert_eq!(book.bod.entries.len(), 2);
        assert_eq!(
            book.user_states.values().next().unwrap().untriggered.len(),
            2
        );
        let f = &dex.funding_tracker;
        assert_eq!(
            f.asset_to_premiums.keys().map(|k| k.0).collect::<Vec<_>>(),
            [1, 3, 256]
        );
        assert_eq!(
            f.asset_to_premiums[&Perp(3)],
            [
                Float(1.5_f64.to_bits()),
                Float(1 << 63),
                Float(0.25_f64.to_bits())
            ]
        );
        assert_eq!(f.asset_to_premiums[&Perp(256)], [Float(1)]);
        assert_eq!(f.default_clamp, Float(1 << 63));
        assert_eq!(f.default_impact_usd, u64::from(u32::MAX));
        assert_eq!(f.override_impact_usd.0, [(Perp(3), 0x1234), (Perp(1), 0)]);
        assert_eq!(
            f.perp_to_funding_multiplier
                .0
                .iter()
                .map(|p| p.0.0)
                .collect::<Vec<_>>(),
            [3, 1, 256]
        );
        assert_eq!(f.perp_to_funding_interest_rate.0, [(Perp(1), Float(1))]);
        assert_eq!(
            f.perp_to_funding_clamp.0,
            [(Perp(256), Float(1.5_f64.to_bits()))]
        );
        assert!(f.use_binance_formula);
        assert_eq!(
            f.hl_only_perps.iter().map(|k| k.0).collect::<Vec<_>>(),
            [1, 3, 256]
        );
        let t = &dex.twap_tracker;
        assert_eq!(t.running_heap.0.len(), 6);
        let state = &t.user_to_id_to_state.values().next().unwrap()[&1];
        assert_eq!(state.schedule.asset, Perp(10));
        assert_eq!(t.user_to_id_to_waiting.values().next().unwrap().len(), 2);
        let notes = &dex.perp_to_annotation;
        assert_eq!(notes[&Perp(1)], notes[&Perp(256)]);
        assert_eq!(notes[&Perp(3)].keywords, ["one", "two"]);
        assert_eq!(notes[&Perp(3)].display_name.as_deref(), Some("name"));
    }

    #[test]
    fn second_dex_sparse_members_and_full_width_words() {
        let all = canonical(ALTERNATE).unwrap();
        let [first, second] = all.0.as_slice() else {
            panic!("expected two DEXes")
        };
        assert!(first.perp_to_annotation.is_empty());
        assert_eq!(first.books.0[0].last_trade_px.0.get(), u64::MAX);
        let f = &first.funding_tracker;
        assert_eq!(f.default_clamp, Float(0x7ff0_0000_0000_0001));
        assert_eq!(f.default_impact_usd, u64::MAX);
        assert_eq!(f.override_impact_usd.0, [(Perp(u64::MAX), u64::MAX)]);
        assert_eq!(f.hl_only_perps.len(), 1);
        assert!(second.books.0.is_empty());
        let notes = &second.perp_to_annotation;
        assert_eq!(notes[&Perp(0)].category, "µ");
        assert_eq!(notes[&Perp(0)].display_name, None);
        assert_eq!(notes[&Perp(u64::MAX)].display_name.as_deref(), Some(""));
        assert_eq!(notes[&Perp(u64::MAX)].last_update_time, epoch());
    }

    #[test]
    fn editing_nested_data_regenerates_values_and_checks_uniqueness() {
        let mut all = canonical(POPULATED).unwrap();
        all.0[0].perp_to_annotation.clear();
        all.0[0].funding_tracker.override_impact_usd.0.reverse();
        all.0[0].books.0[0].asset = 121;
        let out = encode(&all).unwrap();
        assert_eq!(out[1], 0x83);
        assert!(!out.windows(18).any(|w| w == b"perp_to_annotation"));
        assert_eq!(canonical(&out), Some(all.clone()));
        all.0[0]
            .funding_tracker
            .override_impact_usd
            .0
            .push((Perp(3), 17));
        assert!(encode(&all).is_err());
    }

    #[test]
    fn complete_values_only() {
        for bytes in [POPULATED, ALTERNATE] {
            for end in 0..bytes.len() {
                assert!(canonical(&bytes[..end]).is_none(), "truncated at {end}");
            }
            let mut long = bytes.to_vec();
            long.push(0);
            assert!(canonical(&long).is_none());
        }
        assert_eq!(canonical(&[0x90]), Some(PerpDexs(Vec::new())));
        assert!(canonical(&[0xdc, 0, 0]).is_none());
        assert!(canonical(&[0xc3]).is_none());
    }

    fn unhex(text: &str) -> Vec<u8> {
        assert_eq!(text.len() % 2, 0);
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn named_controls_follow_the_recorded_target_outcomes() {
        let rows = include_str!(
            "../../../../../research/work-items/RE-009-node115-abci-perp-checkpoint/controls.tsv"
        );
        let mut count = (0, 0);
        for row in rows.lines().skip(1) {
            let [case, class, _, _, input, encoded] = row.split('\t').collect::<Vec<_>>()[..]
            else {
                panic!("invalid control row");
            };
            let raw = unhex(input);
            assert!(canonical(&raw).is_none(), "{case}");
            match class {
                "refused" => {
                    assert_eq!(encoded, "-");
                    count.0 += 1;
                }
                "normalized" => {
                    let expected = unhex(encoded);
                    let decoded = canonical(&expected).expect(case);
                    let mut c = Cursor { bytes: &raw, at: 0 };
                    let value = PerpDexs::read(&mut c, None).expect(case);
                    assert_eq!(c.at, raw.len(), "{case}");
                    assert_eq!(value, decoded, "{case}");
                    assert_eq!(encode(&value).unwrap(), expected, "{case}");
                    count.1 += 1;
                }
                _ => panic!("unknown control {case}"),
            }
        }
        assert_eq!(count, (19, 7));
    }

    #[test]
    fn omission_combinations_and_nonfinite_table_values() {
        let rows = include_str!(
            "../../../../../research/work-items/RE-009-node115-abci-perp-checkpoint/boundary.tsv"
        );
        let mut seen = Vec::new();
        for row in rows.lines().skip(1) {
            let [case, _, encoded] = row.split('\t').collect::<Vec<_>>()[..] else {
                panic!("invalid boundary row");
            };
            let value = canonical(&unhex(encoded)).expect(case);
            seen.push(case);
            match case {
                "empty" => assert!(value.0.is_empty()),
                "minimal" => assert!(value.0[0].perp_to_annotation.is_empty()),
                "annotations" => {
                    let notes = &value.0[0].perp_to_annotation;
                    assert_eq!(notes.len(), 32);
                    for mask in 0..32 {
                        let note = &notes[&Perp(mask)];
                        assert_eq!(note.last_update_time != epoch(), mask & 1 != 0);
                        assert_eq!(!note.category.is_empty(), mask & 2 != 0);
                        assert_eq!(!note.description.is_empty(), mask & 4 != 0);
                        assert_eq!(note.display_name.is_some(), mask & 8 != 0);
                        assert_eq!(!note.keywords.is_empty(), mask & 16 != 0);
                    }
                }
                "ordered" => {
                    let f = &value.0[0].funding_tracker;
                    assert_eq!(f.override_impact_usd.0[0], (Perp(u64::MAX), 0));
                    assert_eq!(f.perp_to_funding_multiplier.0[0].0, Perp(u64::MAX));
                    assert_eq!(f.perp_to_funding_interest_rate.0[0].0, Perp(65536));
                    assert_eq!(f.perp_to_funding_clamp.0[0].0, Perp(128));
                    assert_eq!(
                        f.asset_to_premiums[&Perp(u64::MAX)],
                        [
                            Float(0x7ff0_0000_0000_0001),
                            Float(f64::NEG_INFINITY.to_bits()),
                            Float(0xfff8_0000_0000_0100),
                            Float(1)
                        ]
                    );
                }
                _ => panic!("unknown boundary {case}"),
            }
        }
        assert_eq!(seen, ["empty", "minimal", "annotations", "ordered"]);
    }

    #[test]
    fn perp_book_domains_agree_with_the_two_native_arms() {
        let rows = include_str!(
            "../../../../../research/work-items/RE-009-node115-abci-perp-checkpoint/books.tsv"
        );
        let mut counts = (0, 0);
        for row in rows.lines().skip(1) {
            let [field, value, status, _, _, _, input] = row.split('\t').collect::<Vec<_>>()[..]
            else {
                panic!("invalid book row");
            };
            let bytes = unhex(input);
            let mut c = Cursor {
                bytes: &bytes,
                at: 0,
            };
            let books = Books::read(&mut c, None);
            match status {
                "accepted" => {
                    let mut out = Vec::new();
                    books.unwrap().encode(&mut Writer(&mut out)).unwrap();
                    assert_eq!(c.at, bytes.len(), "{field} {value}");
                    assert_eq!(out, bytes, "{field} {value}");
                    counts.0 += 1;
                }
                "returned" => {
                    assert!(books.is_err(), "{field} {value}");
                    counts.1 += 1;
                }
                _ => panic!("unknown status {status}"),
            }
        }
        assert_eq!(counts, (11, 8));
    }
}
