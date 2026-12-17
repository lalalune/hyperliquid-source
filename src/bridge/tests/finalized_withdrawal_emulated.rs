//! Executed-byte comparison of `vote_eth_finalized_withdrawal` with node #115.
//!
//! `oracle.tsv` comes from interpreting the target bytes of `0x2c02dd0`, its
//! twin `0x54f2b10` and the recording instantiation `0x54f2840` with
//! tools/x86_115.py (packet
//! research/work-items/RE-005-node115-bridge-request-mutation/finalized-withdrawal-emulation/).
//! Each row gives the 88-byte payload, the perp DEX 0.. withdraw fees, the
//! Exchange time and the 112-byte image returned by the state-step stub, and
//! what the native code did with them: whether it called the state step, the
//! 112-byte result (0xa5 marks bytes it never wrote), the arguments it handed
//! to the ledger sink, and the panic. The model runs on the same inputs.
use std::cell::Cell;
use std::collections::HashMap;
use std::panic::{self, AssertUnwindSafe};

use bridge::finalized_withdrawal::{
    vote_eth_finalized_withdrawal, ExchangeView, LedgerDelta, LedgerSink, INVALID_INPUT_NUMBER,
    INVALID_PERP_DEX, MISSING_PERP_DEX_PANIC,
};
use bridge::state::{WithdrawalEntryError, BRIDGE2_OK_DISCRIMINANT};

const ORACLE: &str = include_str!(
    "../../../research/work-items/RE-005-node115-bridge-request-mutation/finalized-withdrawal-emulation/oracle.tsv"
);
/// Fill byte of the interpreter's heap: result bytes the native code never wrote.
const UNWRITTEN: u8 = 0xa5;
const INSTANTIATIONS: [&str; 3] = ["0x2c02dd0", "0x54f2b10", "0x54f2840"];

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn unhex<const N: usize>(text: &str) -> [u8; N] {
    assert_eq!(text.len(), 2 * N, "{text}");
    let mut out = [0u8; N];
    for (index, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[2 * index..2 * index + 2], 16).unwrap();
    }
    out
}

fn rows() -> Vec<HashMap<&'static str, &'static str>> {
    let mut lines = ORACLE.lines();
    let header: Vec<&str> = lines.next().unwrap().split('\t').collect();
    lines
        .map(|line| {
            let fields: Vec<&str> = line.split('\t').collect();
            assert_eq!(fields.len(), header.len(), "{line}");
            header.iter().copied().zip(fields).collect()
        })
        .collect()
}

#[derive(Default)]
struct Recorder(Vec<String>);

impl LedgerSink for Recorder {
    fn record(
        &mut self,
        users: Vec<[u8; 20]>,
        time: &[u8; 12],
        hash: &[u8; 32],
        delta: LedgerDelta,
    ) {
        self.0.push(format!(
            "users={};len={};cap={};time={};hash={};delta={}",
            hex(&users.concat()),
            users.len(),
            users.capacity(),
            hex(time),
            hex(hash),
            hex(&delta.image_prefix())
        ));
    }
}

/// What the model does with one oracle row, in the oracle's own columns.
#[derive(Debug, PartialEq)]
struct Observed {
    step: String,
    out: String,
    sink: String,
    panic: String,
}

/// The native result image for a model outcome: success writes only the word,
/// the amount gate writes the word and the amount at +8, and other words are
/// forwarded whole.
fn native_out(result: &Result<(), WithdrawalEntryError>) -> [u8; 112] {
    let mut out = [UNWRITTEN; 112];
    match result {
        Ok(()) => out[..2].copy_from_slice(&BRIDGE2_OK_DISCRIMINANT.to_le_bytes()),
        Err(WithdrawalEntryError::AmountOutOfRange(amount)) => {
            out[..2].copy_from_slice(&INVALID_INPUT_NUMBER.to_le_bytes());
            out[8..16].copy_from_slice(&amount.to_le_bytes());
        }
        Err(WithdrawalEntryError::Forwarded(image)) => out = *image,
    }
    out
}

fn model(row: &HashMap<&str, &str>) -> Observed {
    let input: [u8; 88] = unhex(row["input"]);
    let fees: Vec<u64> = match row["fees"] {
        "-" => Vec::new(),
        list => list.split(',').map(|fee| fee.parse().unwrap()).collect(),
    };
    let time: [u8; 12] = unhex(row["time"]);
    let image: [u8; 112] = unhex(row["image"]);
    let exchange = ExchangeView {
        perp_dex_withdraw_fees: &fees,
        time,
    };
    let called = Cell::new(false);
    let mut sink = Recorder::default();
    let outcome = panic::catch_unwind(AssertUnwindSafe(|| {
        vote_eth_finalized_withdrawal(
            &input,
            &exchange,
            |step_time| {
                called.set(true);
                assert_eq!(
                    *step_time, time,
                    "R9 of the state step is the Exchange time"
                );
                image
            },
            &mut sink,
        )
    }));
    let (out, panic) = match outcome {
        Ok(result) => (hex(&native_out(&result)), "-".to_string()),
        Err(payload) => {
            let text = payload
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| payload.downcast_ref::<&str>().map(|text| text.to_string()))
                .unwrap();
            ("-".to_string(), text)
        }
    };
    assert!(sink.0.len() <= 1);
    Observed {
        step: if called.get() { "1" } else { "0" }.to_string(),
        out,
        sink: sink.0.pop().unwrap_or_else(|| "-".to_string()),
        panic,
    }
}

/// The oracle row in the model's terms. The native panic column carries the
/// executed unwrap message, the text the Display arm `0x46ef710` wrote for
/// the error value, the error word and the Location. `unwrap` joins message
/// and Debug text with ": ", and Debug `0x46ef6d0` formats the Display text.
fn expected(row: &HashMap<&str, &str>) -> Observed {
    let panic = match row["panic"] {
        "-" => "-".to_string(),
        text => {
            let parts: Vec<&str> = text.split('|').collect();
            assert_eq!(parts[0], "unwrap", "{text}");
            assert_eq!(parts[3], format!("{INVALID_PERP_DEX:#x}"));
            assert_eq!(parts[4], "l1/src/dex_registry/clearinghouses.rs:11:29");
            format!("{}: {}", parts[1], parts[2])
        }
    };
    Observed {
        step: row["step"].to_string(),
        out: row["out"].to_string(),
        sink: row["sink"].to_string(),
        panic,
    }
}

fn quiet<T>(body: impl FnOnce() -> T) -> T {
    let hook = panic::take_hook();
    panic::set_hook(Box::new(|_| {}));
    let value = body();
    panic::set_hook(hook);
    value
}

/// Allocation failure (`0x64df490` with align 1 and size 20 after the state
/// step and the error drop) is outside the model and is skipped.
fn comparable(row: &HashMap<&str, &str>) -> bool {
    !row["panic"].starts_with("alloc_error|")
}

/// Rows whose state-step image carries an error word together with a byte 2
/// other than 1. The word test (`cmp ecx, 0x1a2` at `0x2c02e5c`, `jne
/// 0x2c02fa9`) runs before the flag test (`cmp al, 1` at `0x2c02e68`), so
/// the native code forwards all 112 bytes of these images.
fn error_word_with_other_flag(row: &HashMap<&str, &str>) -> bool {
    let image: [u8; 112] = unhex(row["image"]);
    image[..2] != BRIDGE2_OK_DISCRIMINANT.to_le_bytes() && image[2] != 1
}

#[test]
fn model_matches_all_three_interpreted_instantiations() {
    let rows = rows();
    assert_eq!(rows.len(), 84);
    for name in INSTANTIATIONS {
        assert_eq!(rows.iter().filter(|row| row["fn"] == name).count(), 28);
    }
    let unordered: Vec<_> = rows
        .iter()
        .filter(|row| error_word_with_other_flag(row))
        .collect();
    assert_eq!(unordered.len(), 12);
    assert!(unordered
        .iter()
        .all(|row| row["out"] == row["image"] && row["sink"] == "-"));
    let skipped: Vec<_> = rows.iter().filter(|row| !comparable(row)).collect();
    assert_eq!(skipped.len(), 3);
    assert!(skipped
        .iter()
        .all(|row| row["panic"] == "alloc_error|align=1|size=20"
            && row["scenario"] == "alloc_failure"));
    let mut decisions = 0;
    let mut panics = 0;
    quiet(|| {
        for row in rows.iter().filter(|row| comparable(row)) {
            let expected = expected(row);
            assert_eq!(model(row), expected, "{} {}", row["fn"], row["scenario"]);
            decisions += usize::from(expected.sink != "-");
            panics += usize::from(expected.panic != "-");
        }
    });
    assert_eq!((decisions, panics), (21, 3));
    assert!(rows
        .iter()
        .filter(|row| row["panic"].starts_with("unwrap|"))
        .all(|row| expected(row).panic == MISSING_PERP_DEX_PANIC));
}

#[test]
fn comparison_detects_single_field_changes() {
    let rows = rows();
    let decide = rows
        .iter()
        .find(|row| row["fn"] == "0x2c02dd0" && row["scenario"] == "decide")
        .unwrap();
    let observed = model(decide);
    assert_eq!(observed, expected(decide));
    let flip = |text: &str, at: usize| {
        let mut bytes = text.as_bytes().to_vec();
        bytes[at] = if bytes[at] == b'0' { b'1' } else { b'0' };
        String::from_utf8(bytes).unwrap()
    };
    let base = expected(decide);
    let changed = [
        Observed {
            step: "0".into(),
            ..expected(decide)
        },
        Observed {
            out: flip(&base.out, 0),
            ..expected(decide)
        },
        Observed {
            out: flip(&base.out, 223),
            ..expected(decide)
        },
        Observed {
            sink: flip(&base.sink, base.sink.len() - 1),
            ..expected(decide)
        },
        Observed {
            sink: base.sink.replace("len=1", "len=2"),
            ..expected(decide)
        },
        Observed {
            sink: "-".into(),
            ..expected(decide)
        },
        Observed {
            panic: MISSING_PERP_DEX_PANIC.into(),
            ..expected(decide)
        },
    ];
    for control in changed {
        assert_ne!(observed, control);
    }
}
