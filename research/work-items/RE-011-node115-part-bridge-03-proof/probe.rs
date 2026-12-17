use node115_bridge_request_abi::ContractRegistry;
use std::io::{self, Read, Write};

fn main() {
    let mut input = io::stdin().lock();
    let mut output = io::stdout().lock();
    let mut header = [0; 35];
    while input.read(&mut header[..1]).unwrap() == 1 {
        input.read_exact(&mut header[1..]).unwrap();
        let word = |i| u64::from_le_bytes(header[i..i + 8].try_into().unwrap());
        let mut data = vec![0; header[0] as usize * 512];
        input.read_exact(&mut data).unwrap();
        let registry = ContractRegistry {
            root: word(1),
            height: word(9),
            resolve: |label: u64| {
                let n = label.checked_sub(0x600000000)? as usize;
                data.get(n..n.checked_add(512)?)
            },
        };
        let mut out = [0xd3; 21];
        let status = if header[18] == 255 {
            registry.lookup(
                header[17],
                u128::from_le_bytes(header[19..].try_into().unwrap()),
                &mut out,
            )
        } else {
            registry.withdrawal_reply(header[18], &mut out)
        };
        output.write_all(&[status.is_some() as u8]).unwrap();
        output.write_all(&out).unwrap();
    }
}
