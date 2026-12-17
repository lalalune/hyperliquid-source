use node115_bridge_request_abi::*;
use std::io::{self, Read, Write};

fn main() -> io::Result<()> {
    let mut data = Vec::new();
    io::stdin().read_to_end(&mut data)?;
    let mut input = data.as_slice();
    let mut out = io::BufWriter::new(io::stdout().lock());
    fn take<const N: usize>(input: &mut &[u8]) -> [u8; N] {
        let mut v = [0; N];
        input.read_exact(&mut v).unwrap();
        v
    }
    fn word(input: &mut &[u8]) -> u64 {
        u64::from_le_bytes(take(input))
    }
    while !input.is_empty() {
        let epoch = word(&mut input);
        let address = take(&mut input);
        let mut scratch = take(&mut input);
        let mut roster = WithdrawalRoster::default();
        for _ in 0..word(&mut input) {
            let validators = roster.0.entry(word(&mut input)).or_default();
            for _ in 0..word(&mut input) {
                let key = take(&mut input);
                assert!(validators
                    .insert(
                        key,
                        (take(&mut input), WithdrawalStakes::Tree(Default::default()))
                    )
                    .is_none());
            }
        }
        roster.resolve_signer(epoch, &address, &mut scratch);
        out.write_all(&scratch)?;
        let mut output = [0xd6; 112];
        let mut first = [0; 21];
        first[1..].copy_from_slice(&address);
        let key = withdrawal_reply(&address, &first, || scratch, &mut output);
        out.write_all(&output)?;
        out.write_all(&key.unwrap_or_default())?;
    }
    out.flush()
}
