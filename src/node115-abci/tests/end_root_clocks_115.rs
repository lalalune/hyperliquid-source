//! Time-varying inputs to both #115 selectors. The TSV comes from the offline
//! x86 interpreter. The 171 fixed-time cases remain in eob_root_selector_115.
#![forbid(unsafe_code)]

use node115_abci::engine::{
    AbciEngine, CalendarHourError, EndOfBlockSelectorError, PeriodicCleanupDecision, RootPlanError,
};
use node115_abci::state::{AbciState, ClockWords, ReplayInitializer, RestoredState};
use std::cell::RefCell;

const VECTORS: &str =
    include_str!("../../../research/work-items/RE-009-node115-abci-end-root-clocks/clocks.tsv");

fn clock(s: &str) -> ClockWords {
    let words: Vec<u32> = s.split(',').map(|w| w.parse().unwrap()).collect();
    let [date_word, seconds, nanos] = words.try_into().unwrap();
    ClockWords {
        date_word,
        seconds,
        nanos,
    }
}

fn optional_clock(s: &str) -> Option<ClockWords> {
    (s != "-").then(|| clock(s))
}

#[test]
fn separate_clock_reads_match_both_selector_bodies() {
    let mut count = 0;
    let mut reads = 0;
    for line in VECTORS.lines().skip(1) {
        let columns: Vec<_> = line.split('\t').collect();
        let [
            case,
            mode,
            height,
            freeze,
            chain,
            aws,
            daily,
            last,
            samples,
            trace,
            outcome,
            cleanup,
            path,
            visor,
            after,
            dispatch,
            raw,
            linked,
        ] = columns[..]
        else {
            panic!("invalid vector {line}");
        };
        let height: u64 = height.parse().unwrap();
        let freeze = (freeze != "-").then(|| freeze.parse().unwrap());
        let state = AbciState::new(
            RestoredState {
                checkpoint_path: height.to_string().into(),
                height,
                round: 500,
                loader_seq: 115,
                copied_round: 500,
                replay_initializer: ReplayInitializer {
                    initial_height: 777,
                    initial_round: 500,
                },
            },
            7,
            freeze,
        );
        let mut engine = AbciEngine::new(state)
            .with_root_context_mode(mode.parse().unwrap())
            .with_evm_maintenance_state(clock(last), daily == "1");

        let mut times = samples.split('/').filter_map(optional_clock);
        let calls = RefCell::new(Vec::new());
        let result = engine.select_end_of_block_root_with_clock(
            chain.parse().unwrap(),
            aws.parse().unwrap(),
            || {
                calls.borrow_mut().push("now");
                reads += 1;
                times
                    .next()
                    .unwrap_or_else(|| panic!("{case} sampled too often"))
            },
            |_| {
                calls.borrow_mut().push("raw");
                [1; 32]
            },
            |_, _| {
                calls.borrow_mut().push("save");
                vec![0x42]
            },
        );

        // The callback sees no call site tag. Check the order against raw and save,
        // then check the receiving fields to distinguish consecutive clock reads.
        let expected: Vec<_> = trace
            .split(',')
            .filter(|s| *s != "-")
            .map(|s| match s {
                "raw" | "save" => s,
                "hour" | "path" | "visor" | "maintenance" => "now",
                _ => panic!("unknown event {s}"),
            })
            .collect();
        assert_eq!(calls.into_inner(), expected, "{case}");
        assert_eq!(times.next(), None, "{case}");
        assert_eq!(engine.last_evm_maintenance_time, clock(after), "{case}");
        assert_eq!(
            engine.local_raw_history.contains_key(&height),
            raw == "1",
            "{case}"
        );
        assert_eq!(
            engine.linked_history.contains_key(&height),
            linked == "1",
            "{case}"
        );
        match outcome {
            "ok" => {
                let selection = result.unwrap();
                let report = selection.report;
                assert_eq!(selection.cleanup_path_time, optional_clock(path), "{case}");
                assert_eq!(
                    report.visor_snapshot.map(|snap| snap.wall_clock_time),
                    optional_clock(visor),
                    "{case}",
                );
                assert_eq!(
                    report.evm_maintenance_daily_tar,
                    (dispatch != "-").then_some(dispatch == "1"),
                    "{case}",
                );
                let decision = match cleanup {
                    "-" => None,
                    "early" => Some(PeriodicCleanupDecision::SkippedBeforeHourTwo {
                        hour: (clock(samples.split('/').next().unwrap()).seconds / 3600) as u8,
                    }),
                    "skipped" => Some(PeriodicCleanupDecision::SkippedByGate),
                    "eligible" => Some(PeriodicCleanupDecision::EligibleForRemoval),
                    _ => panic!("unknown cleanup result {cleanup}"),
                };
                assert_eq!(report.periodic_cleanup, decision, "{case}");
            }
            "past_freeze" => assert_eq!(
                result.unwrap_err(),
                EndOfBlockSelectorError::Plan(RootPlanError::PastFreeze {
                    height,
                    freeze: freeze.unwrap(),
                }),
                "{case}"
            ),
            "hour25" => assert_eq!(
                result.unwrap_err(),
                EndOfBlockSelectorError::CalendarHour(CalendarHourError::OutOfRange { hour: 25 }),
                "{case}"
            ),
            _ => panic!("unknown outcome {outcome}"),
        }
        count += 1;
    }
    assert_eq!((count, reads), (17, 47));
}
