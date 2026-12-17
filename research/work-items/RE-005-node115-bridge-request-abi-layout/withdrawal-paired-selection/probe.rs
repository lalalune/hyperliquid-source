use node115_bridge_request_abi::{prepare_withdrawal, SelectionUpdate::*, WithdrawalStore::*};
use std::io::{Read, Write};

fn main() {
    let mut bytes = vec![];
    std::io::stdin().read_to_end(&mut bytes).unwrap();
    let mut out = std::io::stdout().lock();
    for case in bytes.chunks_exact(34) {
        let mode = case[0];
        let mut input = core::array::from_fn(|j| (j * 13 + 1) as u8);
        input[7] = 5;
        let mut reply = [0; 112];
        reply[..2].copy_from_slice(&0x1a2u16.to_le_bytes());
        reply[2..34].copy_from_slice(&case[2..]);
        let mut output = [0xcd; 112];
        let args = prepare_withdrawal(&input, &[0; 20], &[0; 21], || reply, |_| true, &mut output)
            .unwrap();
        let mut choice = match case[1] {
            255 => None,
            254 => Some(args.keys.nested),
            bit => {
                let mut k = args.keys.nested;
                if bit < 64 {
                    k.word ^= 1 << bit;
                } else {
                    k.address[(bit / 8 - 8) as usize] ^= 1 << (bit % 8);
                }
                Some(k)
            }
        };
        let mut store = Ring(Default::default());
        if mode & 8 != 0 {
            store = Ring([(args.tagged[1..].try_into().unwrap(), [0; 9])].into());
        }
        let mut checks = vec![];
        let result = args
            .apply_paired(
                &mut choice,
                &mut store,
                |key| key == &[0x41; 32],
                |s| {
                    let Ring(r) = s else { panic!() };
                    let marker = r.front().map_or(0, |row| if row.1[0] == 0 { 1 } else { 2 });
                    checks.push(marker);
                    mode & (1 << (checks.len() - 1)) != 0
                },
                &mut output,
            )
            .unwrap();
        out.write_all(&output).unwrap();
        out.write_all(&[
            match result {
                SignerMissing => 0,
                Conflict => 1,
                Updated => 2,
                Selected => 3,
            },
            checks.len() as u8,
        ])
        .unwrap();
        out.write_all(&checks).unwrap();
        out.write_all(&[choice.is_some() as u8]).unwrap();
        if let Some(k) = choice {
            out.write_all(&k.native_prefix()).unwrap();
        }
        let Ring(r) = store else { panic!() };
        out.write_all(&[r.len() as u8]).unwrap();
        for (k, v) in r {
            out.write_all(&k).unwrap();
            for w in v {
                out.write_all(&w.to_le_bytes()).unwrap();
            }
        }
    }
}
