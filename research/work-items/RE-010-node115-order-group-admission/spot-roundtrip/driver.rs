use node115_order_group_admission::conversion::{asset::Registry, spot::*, *};
use std::io::{self, Read, Write};

fn main() {
    let mut input = vec![];
    io::stdin().read_to_end(&mut input).unwrap();
    assert_eq!(input.len() % 14, 0);
    let mut out = io::BufWriter::new(io::stdout().lock());
    let registry = Registry {
        dexes: &[],
        restricted: &[[0; 20]; 8],
        exempt: &[[0; 20]; 8],
        state: &[0; 0x4e10],
    };
    for c in input.chunks_exact(14) {
        let external = u32::from_le_bytes(c[..4].try_into().unwrap());
        let id = u32::from_le_bytes(c[4..8].try_into().unwrap()) as u64;
        let pair = [c[8] as u64, c[9] as u64];
        let first = c[10] as u64;
        let links: &[u64] = match c[11] {
            0 => &[],
            1 => &[1],
            2 => &[1, 0],
            3 => &[2],
            _ => unreachable!(),
        };
        let token_outcomes = match c[12] {
            0 => Default::default(),
            1 => [(first, id)].into(),
            2 => [(first, id + 1)].into(),
            3 => [(first, u64::MAX)].into(),
            _ => unreachable!(),
        };
        let spot = SpotRegistry {
            first_tokens: &[2, first],
            token_markets: &[links, &[0], &[1]],
            outcomes: &[(id, pair), (u64::MAX, [first, first])].into(),
            token_outcomes: &token_outcomes,
            excluded: &if c[13] != 0 {
                [first].into()
            } else {
                Default::default()
            },
        };
        let key = if external < 110000 {
            external - 10000
        } else {
            external
        };
        let index = match spot.resolve(key.into()) {
            Ok(m) => m.unwrap_or(u64::MAX),
            Err(Bounds::Token) => u64::MAX - 1,
            Err(Bounds::Market) => u64::MAX - 2,
        };
        let mut row = [0; 56];
        row[32..36].copy_from_slice(&c[..4]);
        let image = match registry.admit_asset(
            &row,
            &[0; 20],
            PriceBuffers {
                slot: [0xdf; 112],
                destination: [0xb4; 112],
            },
            &spot,
            |_| unreachable!(),
            |_, _| unreachable!(),
        ) {
            Ok(i) => i,
            Err(AdmissionError::Spot(Bounds::Token)) => [0xa1; 112],
            Err(AdmissionError::Spot(Bounds::Market)) => [0xa2; 112],
            Err(e) => panic!("{e:?}"),
        };
        out.write_all(&index.to_le_bytes()).unwrap();
        out.write_all(&image).unwrap();
    }
}
