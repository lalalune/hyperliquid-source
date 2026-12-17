use evm::precompiles::*;
use std::collections::BTreeMap;

fn main() {
    let mut tokens = vec![0; 10001];
    tokens[0] = 1;
    let mut state = SpotReadState {
        spot_tokens: &tokens,
        token_spots: &[vec![1], vec![0], vec![1], vec![0]],
        pairs: &BTreeMap::from([(7, [0, 1]), (419496729, [2, 3])]),
        token_pairs: &BTreeMap::from([(0, 7), (1, 7), (2, 419496729), (3, 419496729)]),
    };
    let mut high = tokens.clone();
    high[..2].copy_from_slice(&[3, 2]);
    let mut count = 0;
    let mut calls = 0;
    for line in std::fs::read_to_string(std::env::args().nth(1).unwrap())
        .unwrap()
        .lines()
    {
        let mut fields = line.splitn(5, ' ');
        let n: usize = fields.next().unwrap().parse().unwrap();
        let id: u32 = fields.next().unwrap().parse().unwrap();
        let gas = fields.next().unwrap().parse().unwrap();
        let index = fields.next().unwrap().parse::<usize>().ok();
        let expected = fields.next().unwrap();
        state.spot_tokens = if id >= 4294967290 { &high } else { &tokens };
        let mut data = vec![0; n];
        if n >= 32 {
            data[28..32].copy_from_slice(&id.to_be_bytes());
            data[32..].fill(255);
        }
        let mut seen = None;
        let actual = execute_spot_read_precompile(&data, gas, &state, |i| {
            calls += 1;
            seen = Some(i);
            0xfedcba9876543210
        });
        assert_eq!(index, seen, "{line}");
        let want = if expected == "oog" {
            ReadPrecompileOutput::OutOfGas
        } else if let Ok(gas_used) = expected.parse() {
            let mut bytes = vec![0; 24];
            bytes.extend([0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10]);
            ReadPrecompileOutput::Ok { gas_used, bytes }
        } else {
            ReadPrecompileOutput::Error(expected.to_string())
        };
        assert_eq!(actual, want, "{line}");
        count += 1;
    }
    println!("{count} cases passed, {calls} book calls");
}
