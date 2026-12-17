use node115_order_group_admission::{
    conversion::{asset::*, batch::*, spot::*, *},
    prepared::Checks,
    PreparedRow,
};
use std::{
    cell::Cell,
    collections::BTreeSet,
    io::{self, Read, Write},
};

#[derive(Default)]
struct State {
    visits: Cell<usize>,
    caps: Cell<u8>,
}
impl Checks for State {
    fn shares(&mut self) -> Result<(), u16> {
        unreachable!()
    }
    fn owner_exists(&mut self) -> bool {
        unreachable!()
    }
    fn approval(&mut self, _: &[u8; 20]) -> Option<u64> {
        unreachable!()
    }
    fn collect_costs(&mut self, _: &[PreparedRow]) -> Result<(), u16> {
        Ok(())
    }
    fn requirement(&mut self, _: u32) -> Result<u64, u16> {
        Ok(0)
    }
    fn balance(&mut self) -> u64 {
        0
    }
}
impl<'a> Snapshot<'a> for State {
    fn market(&self, _: u64) -> Market<'a> {
        static HALTED: BTreeSet<u64> = BTreeSet::new();
        static USERS: BTreeSet<[u8; 20]> = BTreeSet::new();
        Market {
            halted: &HALTED,
            users: &USERS,
            limit: 1,
            account_word: 1 << 63,
            mode: 0,
            default_enabled: 0,
        }
    }
    fn account(&self, _: &[u8; 20], _: u64) -> Option<u32> {
        unreachable!()
    }
    fn limit(&self, key: [u8; 21], asset: u64, weight: u64) -> u64 {
        assert_eq!(key[1..], [3; 20]);
        assert!(asset < 2);
        self.caps.set(self.caps.get() + weight as u8);
        50000000
    }
    fn scratch(&self, i: usize) -> (Image, [u8; 24]) {
        assert_eq!(self.visits.replace(i + 1), i);
        ([0xd0 + i as u8; 112], [0; 24])
    }
}

fn main() {
    let mut data = vec![];
    io::stdin().read_to_end(&mut data).unwrap();
    let mut out = io::BufWriter::new(io::stdout().lock());
    let mut activation = [0; 0x4e10];
    activation[0x4d90..0x4d98].copy_from_slice(&0.5f64.to_le_bytes());
    let mut assets = [[0; 32]; 3];
    for (i, a) in assets.iter_mut().enumerate() {
        a[29] = if i == 2 { 7 } else { 6 };
    }
    let mut marks = [[0; 96]; 2];
    for m in &mut marks {
        m[32..40].copy_from_slice(&12345678u64.to_le_bytes());
    }
    let book = Book {
        identity: [3; 20],
        registry: Registry {
            dexes: &[Dex {
                index: 0,
                assets: &assets,
                marks: &marks,
            }],
            state: &activation,
            restricted: &[[0; 20]; 8],
            exempt: &[[0; 20]; 8],
        },
        spot: SpotRegistry {
            first_tokens: &[0],
            token_markets: &[],
            outcomes: &Default::default(),
            token_outcomes: &Default::default(),
            excluded: &Default::default(),
        },
    };
    let mut bytes = data.as_slice();
    while !bytes.is_empty() {
        let count = bytes[0] as usize;
        let mut input = [0; 88];
        input[24..32].copy_from_slice(&(1u64 << 63).to_le_bytes());
        input[80..88].copy_from_slice(&bytes[1..9]);
        let seed: Image = bytes[9..121].try_into().unwrap();
        bytes = &bytes[121..];
        let rows: Vec<InputRow> = bytes[..count * 56]
            .chunks_exact(56)
            .map(|x| x.try_into().unwrap())
            .collect();
        bytes = &bytes[count * 56..];
        let mut state = State::default();
        let mut image = [0xaa; 112];
        let result = book.prepare(
            &input,
            &rows,
            [8, 0x8888],
            &mut state,
            &mut image,
            |all, bid| {
                assert_eq!(all.len(), count);
                assert_eq!(
                    bid,
                    if input[80] == 3 {
                        u32::from_le_bytes(input[84..].try_into().unwrap())
                    } else {
                        0
                    }
                );
                seed
            },
        );
        let (tag, owned) = match result {
            Ok(Batch::Prepared(v)) => (v.len() as u8, v),
            Ok(Batch::Rejected([x])) => {
                assert_eq!(x, image);
                (0, vec![])
            }
            Err(batch::Error::Row {
                index,
                cause: AdmissionError::InvalidDecimals,
            }) => (128 + index as u8, vec![]),
            x => panic!("{x:?}"),
        };
        out.write_all(&[state.visits.get() as u8, state.caps.get(), tag])
            .unwrap();
        out.write_all(&image).unwrap();
        for row in owned {
            out.write_all(&row).unwrap();
        }
    }
}
