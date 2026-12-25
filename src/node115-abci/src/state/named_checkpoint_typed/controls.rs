//! Locus 10 and 11 in the named #115 checkpoint. The `ctr.ac` member and
//! each `uac` value share reader 0x333eef0 and writer 0x4d95850. See
//! RE-009-node115-abci-controls-checkpoint for the two writer replays.
use node115_checkpoint_clock_text::time_producer::DateTime;

use super::super::state_guards::GuardError;
use super::super::state_maps::epoch;
use super::super::state_records::{Value, refuse_byte};
use super::super::state_scalars::Cursor;
use super::exchange::{Keys, SeqMap, named_record};
use super::wire::{self, Encode, Writer};

named_record!(
    #[derive(Default)]
    LiquidationCounters {
        t: u64 = "t" or 0,
        s: u64 = "s" or 0,
        c: u64 = "c" or 0,
        u: u64 = "u" or 0,
        l: u64 = "l" or 0,
    }
);

named_record!(BucketCounter {
    n: u64 = "n" or 0,
    t: DateTime = "t" or epoch(),
});

impl Default for BucketCounter {
    fn default() -> Self {
        Self { n: 0, t: epoch() }
    }
}

named_record!(
    /// The wire keys are case sensitive. In particular `m` is an integer
    /// and `M` is a separate set of five counters.
    #[derive(Default)]
    AbstractionCounters {
        p: u64 = "p" or 0,
        m: u64 = "m" or 0,
        l: u64 = "l" or 0,
        l_upper: u64 = "L" or 0,
        m_upper: LiquidationCounters = "M" or LiquidationCounters::default(),
        b: LiquidationCounters = "b" or LiquidationCounters::default(),
        c: LiquidationCounters = "c" or LiquidationCounters::default(),
        s: BucketCounter = "s" or BucketCounter::default(),
        t: BucketCounter = "t" or BucketCounter::default(),
    }
);

named_record!(
    /// 0x5679120 suppresses `ac` only when both clocks are at the Unix
    /// epoch and every enclosed counter is zero.
    #[derive(Default)]
    ExchangeCounters {
        tn: u64 = "tn" or 0,
        vn: u64 = "vn" or 0,
        tc: u64 = "tc" or 0,
        sc: u64 = "sc" or 0,
        to: u64 = "to" or 0,
        so: u64 = "so" or 0,
        ac: AbstractionCounters = "ac" or AbstractionCounters::default(),
        ad: u64 = "ad" or 0,
    }
);

/// 0x52d4c90 emits pairs in insertion order. A default row remains present
/// as an empty map, including when it is the only entry for its user.
pub type UserAbstractionCounters = SeqMap<AbstractionCounters>;

#[cfg(test)]
mod tests {
    use super::*;

    macro_rules! packet {
        ($file:literal) => {
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../research/work-items/RE-009-node115-abci-controls-checkpoint/",
                $file
            )
        };
    }
    const CTR: &[u8] = include_bytes!(packet!("populated-locus-10.rmp"));
    const UAC: &[u8] = include_bytes!(packet!("populated-locus-11.rmp"));
    const CTR_ALT: &[u8] = include_bytes!(packet!("alternate-locus-10.rmp"));
    const UAC_ALT: &[u8] = include_bytes!(packet!("alternate-locus-11.rmp"));

    fn hex(src: &str) -> Vec<u8> {
        assert!(src.len().is_multiple_of(2));
        (0..src.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&src[i..i + 2], 16).unwrap())
            .collect()
    }

    fn encoded(value: &impl Encode) -> Vec<u8> {
        let mut result = Vec::new();
        value.encode(&mut Writer(&mut result)).unwrap();
        result
    }

    // As in the named checkpoint API, require an exact value boundary and
    // equality with the emitted spelling, including all omitted members.
    fn canonical<T: Value + Encode>(bytes: &[u8]) -> Option<T> {
        let mut c = Cursor { bytes, at: 0 };
        let value = T::read(&mut c, None).ok()?;
        (c.at == bytes.len() && encoded(&value) == bytes).then_some(value)
    }

    fn accepts(index: &str, raw: &[u8]) -> bool {
        match index {
            "10" => canonical::<ExchangeCounters>(raw).is_some(),
            "11" => canonical::<UserAbstractionCounters>(raw).is_some(),
            _ => panic!("unexpected Locus index {index}"),
        }
    }

    // Compare typed values to #115 reader words independently of the wire
    // encoding. Ignore clock padding and table internals as in verify.py.
    fn counter_words(out: &mut Vec<u8>, ac: &AbstractionCounters) {
        for bucket in [&ac.s, &ac.t] {
            out.extend(bucket.n.to_le_bytes());
            out.extend(bucket.t.date.packed.to_le_bytes());
            out.extend(bucket.t.seconds_of_day.to_le_bytes());
            out.extend(bucket.t.nanoseconds.to_le_bytes());
        }
        out.extend(
            [ac.p, ac.m, ac.l, ac.l_upper]
                .into_iter()
                .flat_map(u64::to_le_bytes),
        );
        for row in [&ac.m_upper, &ac.b, &ac.c] {
            out.extend(
                [row.t, row.s, row.c, row.u, row.l]
                    .into_iter()
                    .flat_map(u64::to_le_bytes),
            );
        }
    }

    #[test]
    fn reader_words_and_two_named_writers_agree() {
        let mut comparisons = 0;
        for row in include_str!(packet!("material.tsv")).lines().skip(1) {
            let [fixture, index, words]: [&str; 3] =
                row.split('\t').collect::<Vec<_>>().try_into().unwrap();
            let bytes = match (fixture, index) {
                ("populated", "10") => CTR,
                ("populated", "11") => UAC,
                ("alternate", "10") => CTR_ALT,
                ("alternate", "11") => UAC_ALT,
                _ => panic!("unexpected row {row}"),
            };
            let mut out = Vec::new();
            if index == "10" {
                let x = canonical::<ExchangeCounters>(bytes).unwrap();
                counter_words(&mut out, &x.ac);
                out.extend(
                    [x.tn, x.vn, x.tc, x.sc, x.to, x.so, x.ad]
                        .into_iter()
                        .flat_map(u64::to_le_bytes),
                );
            } else {
                let users = canonical::<UserAbstractionCounters>(bytes).unwrap();
                for (user, ac) in users.0 {
                    out.extend(user.0);
                    counter_words(&mut out, &ac);
                }
            }
            assert_eq!(out, hex(words), "{fixture} {index}");
            for n in 0..bytes.len() {
                assert!(!accepts(index, &bytes[..n]), "{fixture} {index} prefix {n}");
            }
            assert!(!accepts(index, &[bytes, &[0xc0]].concat()));
            comparisons += 1;
        }
        assert_eq!(comparisons, 4);
    }

    #[test]
    fn mutation_preserves_order_and_suppresses_defaults() {
        let mut ctr = canonical::<ExchangeCounters>(CTR).unwrap();
        let mut users = canonical::<UserAbstractionCounters>(UAC).unwrap();
        assert_eq!(users.0[0].0.0, [0xab; 20]);
        assert_eq!(users.0[1].0.0, [1; 20]);
        assert_eq!(users.0[2].0.0, [8; 20]);
        assert_eq!(users.0[0].1, ctr.ac);
        assert_eq!(users.0[1].1, AbstractionCounters::default());
        assert_eq!(ctr.ac.t.t.nanoseconds, 1_123_456_789);
        assert_eq!(ctr.ac.m, 2);
        assert_eq!(ctr.ac.m_upper.l, 9);
        let sparse = users.0.pop().unwrap().1;
        assert_eq!((sparse.l, sparse.l_upper, sparse.c.l), (0, 127, u64::MAX));
        assert_eq!(sparse.s, BucketCounter::default());
        assert_eq!(sparse.t.t.nanoseconds, 1);
        users.0.remove(0);
        users.0[0].1 = sparse.clone();
        assert_eq!(encoded(&users), UAC_ALT);
        ctr.ac = sparse;
        ctr.tn = 0;
        ctr.vn = 0;
        ctr.tc = 0;
        ctr.sc = 0;
        ctr.to = 0;
        ctr.so = 0;
        ctr.ad = 128;
        assert_eq!(encoded(&ctr), CTR_ALT);
        ctr.ac = AbstractionCounters::default();
        ctr.ad = 0;
        assert_eq!(encoded(&ctr), [0x80]);
        users.0.push(users.0[0].clone());
        assert!(users.encode(&mut Writer(&mut Vec::new())).is_err());
        ctr.ac.t.t.seconds_of_day = 86_400;
        assert!(ctr.encode(&mut Writer(&mut Vec::new())).is_err());
    }

    #[test]
    fn replay_rejects_rewritten_and_refused_inputs() {
        let mut fixtures = 0;
        for row in include_str!(packet!("replay.tsv")).lines().skip(1) {
            let [_, scope, index, _, raw, result, refused]: [&str; 7] =
                row.split('\t').collect::<Vec<_>>().try_into().unwrap();
            assert_eq!(scope, "locus");
            assert!(accepts(index, &hex(result)));
            assert!(!accepts(index, &hex(raw)));
            assert!(!accepts(index, &hex(refused)));
            fixtures += 1;
        }
        assert_eq!(fixtures, 4);
        let mut totals = [0; 3];
        for row in include_str!(packet!("boundaries.tsv")).lines().skip(1) {
            let [index, name, status, _, _, raw, result]: [&str; 7] =
                row.split('\t').collect::<Vec<_>>().try_into().unwrap();
            assert_eq!(
                accepts(index, &hex(raw)),
                status == "canonical",
                "{index} {name}"
            );
            if status == "rejected" {
                assert_eq!(result, "-");
            } else {
                assert!(accepts(index, &hex(result)), "{index} {name} output");
            }
            totals[match status {
                "canonical" => 0,
                "rewritten" => 1,
                "rejected" => 2,
                _ => panic!("unexpected status {status}"),
            }] += 1;
        }
        assert_eq!(totals, [35, 36, 76]);
    }
}
