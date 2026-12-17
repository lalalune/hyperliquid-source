use node115_order_group_admission::{
    conversion::{asset::*, batch::*, spot::*, storage::*, *},
    prepared::Checks,
    PreparedRow, ProjectionError,
};
use std::{
    collections::BTreeSet,
    io::{self, Write},
};

#[derive(Default)]
struct Trace {
    calls: Vec<[u64; 3]>,
    fail: usize,
}
impl Heap for Trace {
    fn malloc(&mut self, n: u64) -> u64 {
        self.calls.push([1, 0, n]);
        self.address()
    }
    fn realloc(&mut self, p: u64, n: u64) -> u64 {
        self.calls.push([2, p, n]);
        self.address()
    }
    fn sdallocx(&mut self, p: u64, n: u64) {
        self.calls.push([3, p, n])
    }
}
impl Trace {
    fn address(&self) -> u64 {
        if self.fail == self.calls.len() {
            0
        } else {
            0x10000 * self.calls.len() as u64
        }
    }
}
struct State;
impl Checks for State {
    fn shares(&mut self) -> Result<(), u16> {
        Ok(())
    }
    fn owner_exists(&mut self) -> bool {
        true
    }
    fn approval(&mut self, _: &[u8; 20]) -> Option<u64> {
        unreachable!()
    }
    fn collect_costs(&mut self, _: &[PreparedRow]) -> Result<(), u16> {
        unreachable!()
    }
    fn requirement(&mut self, _: u32) -> Result<u64, u16> {
        unreachable!()
    }
    fn balance(&mut self) -> u64 {
        unreachable!()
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
    fn limit(&self, _: [u8; 21], _: u64, _: u64) -> u64 {
        50_000_000
    }
    fn scratch(&self, _: usize) -> (Image, [u8; 24]) {
        ([0; 112], [0; 24])
    }
}

fn main() {
    let mut out = io::BufWriter::new(io::stdout().lock());
    let mut state = [0; 0x4e10];
    state[0x4d90..0x4d98].copy_from_slice(&0.5f64.to_le_bytes());
    let mut asset = [0; 32];
    asset[29] = 6;
    let mut mark = [0; 96];
    mark[32..40].copy_from_slice(&12345678u64.to_le_bytes());
    let book = Book {
        identity: [3; 20],
        registry: Registry {
            dexes: &[Dex {
                index: 0,
                assets: &[asset],
                marks: &[mark],
            }],
            state: &state,
            restricted: &[[0; 20]; 8],
            exempt: &[[0; 20]; 8],
        },
        spot: SpotRegistry {
            first_tokens: &[],
            token_markets: &[],
            outcomes: &Default::default(),
            token_outcomes: &Default::default(),
            excluded: &Default::default(),
        },
    };
    let mut good = [0; 56];
    good[9] = 2;
    good[16..24].copy_from_slice(&1234567800000000u64.to_le_bytes());
    good[24..32].copy_from_slice(&100u64.to_le_bytes());
    for n in 0..=33 {
        for route in 0..5 {
            for aux in [0u64, 1 << 63, 7] {
                for fail in 0..=5 {
                    let mut rows = vec![good; n];
                    match route {
                        1 => rows.push([0; 56]),
                        2 => {
                            let mut end = good;
                            end[54] = 2;
                            rows.extend([end, [0; 56]])
                        }
                        _ => (),
                    }
                    let mut input = [0; 88];
                    let count = rows.len() as u64;
                    for (i, v) in [
                        if count == 0 { 0 } else { count + 2 },
                        0x1000,
                        count,
                        aux,
                        0x2000,
                    ]
                    .into_iter()
                    .enumerate()
                    {
                        input[i * 8..i * 8 + 8].copy_from_slice(&v.to_le_bytes());
                    }
                    if route == 3 {
                        input[80] = 2;
                    }
                    let mut image = [0xaa; 112];
                    let mut trace = Trace {
                        fail,
                        ..Trace::default()
                    };
                    let result = book.prepare(
                        &input,
                        &rows,
                        Storage::Track(&mut trace),
                        &mut State,
                        &mut image,
                        |_, _| {
                            let mut seed = [0; 112];
                            seed[..2].copy_from_slice(
                                &(if route == 4 { 0xb7u16 } else { 0x1a2 }).to_le_bytes(),
                            );
                            seed
                        },
                    );
                    let mut descriptor = [0; 24];
                    match result {
                        Ok(Batch::Prepared(v)) => {
                            assert_eq!(v.len(), n);
                            descriptor.copy_from_slice(&image[8..32]);
                        }
                        Ok(Batch::Rejected([err])) => assert_eq!(err, image),
                        Err(batch::Error::Group(ProjectionError::AllocationFailed { bytes })) => {
                            assert_eq!(image, [0xaa; 112]);
                            descriptor[..8].copy_from_slice(&bytes.to_le_bytes());
                        }
                        other => panic!("{other:?}"),
                    }
                    out.write_all(&image[..2]).unwrap();
                    out.write_all(&descriptor).unwrap();
                    out.write_all(&[trace.calls.len() as u8]).unwrap();
                    for word in trace.calls.iter().flatten() {
                        out.write_all(&word.to_le_bytes()).unwrap();
                    }
                }
            }
        }
    }
}
