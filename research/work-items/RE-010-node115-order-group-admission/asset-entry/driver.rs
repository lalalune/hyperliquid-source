use node115_order_group_admission::conversion::{asset::*, *};
use std::io::{self, Read, Write};

fn main() {
    let mut input = vec![];
    io::stdin().read_to_end(&mut input).unwrap();
    let keys: [[u8; 20]; 8] =
        std::array::from_fn(|i| input[20 * i..20 * i + 20].try_into().unwrap());
    let mut out = io::BufWriter::new(io::stdout().lock());
    let mut state = [0; 0x4e10];
    state[0x4d90..0x4d98].copy_from_slice(&0.5f64.to_le_bytes());
    let users = Default::default();
    let halted = [0, 1, 10_000].into_iter().collect();
    let mut marks = [[0; 96]; 3];
    marks[2][32..40].copy_from_slice(&12345678u64.to_le_bytes());
    assert_eq!((input.len() - 160) % 79, 0);
    for c in input[160..].chunks_exact(79) {
        let row: &InputRow = c[..56].try_into().unwrap();
        let user = c[56..76].try_into().unwrap();
        let mut meta = [[0; 32]; 3];
        for m in &mut meta {
            m[29] = c[76];
        }
        let dexes = [
            Dex {
                index: c[77] as u64,
                assets: &meta,
                marks: &marks,
            },
            Dex {
                index: 1,
                assets: &meta[..1],
                marks: &[],
            },
        ];
        let registry = Registry {
            dexes: &dexes,
            restricted: &keys,
            exempt: &[[0; 20]; 8],
            state: &state,
        };
        let mut key = u64::MAX;
        let mut converted = false;
        let result = registry.admit_asset(
            row,
            user,
            PriceBuffers {
                slot: [0xdf; 112],
                destination: [0xb4; 112],
            },
            |k| {
                key = k;
                (c[78] != 0).then_some(3)
            },
            |_| Market {
                halted: &halted,
                users: &users,
                limit: 1,
                account_word: 1 << 63,
                mode: 0,
                default_enabled: 0,
            },
            |a, b| {
                converted = true;
                a.convert_row(
                    row,
                    user,
                    b,
                    &[0; 24],
                    |_, _| unreachable!(),
                    |_, _, _| u64::MAX,
                )
            },
        );
        let image = match result {
            Ok(i) => i,
            Err(AdmissionError::DexIdentity) => [0xe1; 112],
            Err(AdmissionError::InvalidDecimals) => [0xe2; 112],
            Err(e) => panic!("{e:?}"),
        };
        out.write_all(&image).unwrap();
        out.write_all(&key.to_le_bytes()).unwrap();
        out.write_all(&[converted as u8]).unwrap();
    }
}
