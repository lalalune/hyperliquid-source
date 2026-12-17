use node115_slice20_equal::{tag95_drain::step, tag95_records::Fault};
use std::io::{self, Read};

fn main() {
    let mut data = Vec::new();
    io::stdin().read_to_end(&mut data).unwrap();
    for row in data.chunks(96 + 16384) {
        let mut state =
            core::array::from_fn(|i| u64::from_le_bytes(row[8 * i..][..8].try_into().unwrap()));
        let mut out = core::array::from_fn(|i| {
            u64::from_le_bytes(row[72 + 8 * i..][..8].try_into().unwrap())
        });
        let mut effects = vec![];
        let status = match step(&row[96..], &mut state, &mut out, &mut |a, b| {
            effects.extend([a, b, 0])
        }) {
            Ok(()) => 0,
            Err(Fault::Call(pc)) => pc,
            Err(e) => panic!("{e:?}"),
        };
        for x in [status].into_iter().chain(state).chain(out).chain(effects) {
            print!("{x} ");
        }
        println!();
    }
}
