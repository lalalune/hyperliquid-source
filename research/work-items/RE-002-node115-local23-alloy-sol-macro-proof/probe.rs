// MIT. Independent fixture for the transfer input and its wire encoding.
use alloy_primitives::{Address, U256};
use alloy_sol_types::{sol, SolCall};
use std::mem::{offset_of, size_of};

sol! { function transfer(address recipient, uint256 quantity); }

fn main() {
    assert_eq!(transferCall::SIGNATURE, "transfer(address,uint256)");
    let address = Address::from(std::array::from_fn::<_, 20, _>(|i| i as u8 + 1));
    let amount = U256::from_le_bytes(std::array::from_fn::<_, 32, _>(|i| 128 + i as u8));
    let call = transferCall { recipient: address, quantity: amount };
    let bytes = call.abi_encode();
    assert_eq!(bytes.len(), 68);
    assert_eq!(&bytes[..4], &[0xa9, 5, 0x9c, 0xbb]);
    assert_eq!(&bytes[4..16], &[0; 12]);
    assert_eq!(&bytes[16..36], address.as_slice());
    assert_eq!(&bytes[36..], &amount.to_be_bytes::<32>());
    println!("{} size={} quantity={} recipient={}", transferCall::SIGNATURE,
             size_of::<transferCall>(), offset_of!(transferCall, quantity),
             offset_of!(transferCall, recipient));
    for byte in bytes {
        print!("{byte:02x}");
    }
    println!();
}
