use node115_bridge_request_abi::{SlotProbe, WithdrawalInputs, WithdrawalKeys};
use std::io::{Read, Write};
fn main() {
    let mut data = Vec::new();
    std::io::stdin().read_to_end(&mut data).unwrap();
    let mut out = std::io::stdout().lock();
    for row in data.chunks_exact_mut(105 + 0x484) {
        let (args, node) = row.split_at_mut(105);
        let request = WithdrawalInputs {
            keys: WithdrawalKeys::from_caller(&[0; 128]).unwrap(),
            tagged: args[..33].try_into().unwrap(),
            auxiliary: args[33..].try_into().unwrap(),
        };
        match request.probe_tree_node(node).unwrap() {
            SlotProbe::Vacant(i) => out.write_all(&[0, i as u8]).unwrap(),
            SlotProbe::Replaced { index, previous } => {
                out.write_all(&[1, index as u8]).unwrap();
                out.write_all(&previous).unwrap();
            }
        }
        out.write_all(node).unwrap();
    }
}
