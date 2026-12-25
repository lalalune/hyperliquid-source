// MIT. Compare the local sol! expansion with a single static address word.
use alloy_primitives::Address;
use alloy_sol_types::{sol, SolCall};

sol! { function balanceOf(address account) external view returns (uint256); }

fn main() {
    assert_eq!(balanceOfCall::SIGNATURE, "balanceOf(address)");
    for bytes in [[0; 20], [255; 20], std::array::from_fn(|i| i as u8 + 1)] {
        let call = balanceOfCall { account: Address::from(bytes) };
        let data = call.abi_encode();
        assert_eq!(data.len(), 36);
        assert_eq!(data[..4], balanceOfCall::SELECTOR);
        assert_eq!(data[4..16], [0; 12]);
        assert_eq!(data[16..], bytes);
        for b in data {
            print!("{b:02x}");
        }
        println!();
    }
}
