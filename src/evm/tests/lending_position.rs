//! Checks `0x0811` against vectors that `RE-004-bole-user-reply-115` took from
//! interpreting the node's bytes.

use evm::address_reads::{execute_lending_position_precompile, LendingAmount, LendingError};
use evm::precompiles::ReadPrecompileOutput;

const VECTORS: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../research/work-items/RE-004-bole-user-reply-115/rust-vectors.tsv"
);

#[test]
fn matches_the_interpreted_callback() {
    let text = std::fs::read_to_string(VECTORS).expect("vectors file");
    let rows = text.lines().filter(|line| !line.starts_with('#')).skip(1);
    let (mut checked, mut skipped) = (0, 0);
    for row in rows {
        let column: Vec<&str> = row.split('\t').collect();
        let number = |at: usize| column[at].parse::<u64>().expect("decimal column");
        // The interpreter stubbed the output constructor. Skip the rows that make it
        // report another length.
        if number(3) != 128 {
            skipped += 1;
            continue;
        }
        // It also stubbed the decoder, so some rows parse an input that is too short.
        // Use 64 bytes there and add the gas for the difference. Any length above
        // 2,000 is out of gas, so 2,001 stands for all of them.
        let parsed = column[4] == "1";
        let recorded = number(1).min(2001) as usize;
        let length = if parsed { recorded.max(64) } else { recorded };
        let extra_gas = 33 * (length - recorded) as u64;
        let user = [7; 20];
        let mut input = vec![0xff; length];
        if parsed {
            input[..32].fill(0);
            input[12..32].copy_from_slice(&user);
            input[32..64].fill(0);
            input[56..64].copy_from_slice(&number(5).to_be_bytes());
        }
        let output = execute_lending_position_precompile(
            &input,
            number(2).saturating_add(extra_gas),
            number(6),
            |_| (column[7] == "1").then(|| [number(13), number(14)]),
            |error| match error {
                LendingError::UnknownToken(_) => "code_fa".into(),
                LendingError::NotLent => "code_f1".into(),
            },
            |key, _| {
                assert_eq!(*key, user);
                let amount = |at| LendingAmount {
                    basis: number(at),
                    scaled: number(at + 1),
                };
                (column[8] == "1").then(|| [amount(9), amount(11)])
            },
        );
        let expected = match column[15] {
            "out_of_gas" => ReadPrecompileOutput::OutOfGas,
            "invalid_input" => ReadPrecompileOutput::Error("Invalid input".into()),
            "reply" => ReadPrecompileOutput::Ok {
                gas_used: number(16) + extra_gas,
                bytes: (0..128)
                    .map(|at| u8::from_str_radix(&column[21][2 * at..2 * at + 2], 16).unwrap())
                    .collect(),
            },
            code => ReadPrecompileOutput::Error(code.into()),
        };
        assert_eq!(output, expected, "{row}");
        checked += 1;
    }
    assert_eq!((checked, skipped), (330, 31));
}
