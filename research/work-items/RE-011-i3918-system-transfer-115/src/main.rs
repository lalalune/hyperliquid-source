#![forbid(unsafe_code)]

use alloy_primitives::{Address, Bytes, B256, U256};
use alloy_sol_types::{
    abi::{encode_sequence, Encoder, Token},
    SolValue,
};

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

// Local name. The binary establishes the selector and ABI fields.
struct SendData {
    user: Address,
    recipient: B256,
    chain: u32,
    amount: U256,
    nonce: u64,
    data: Bytes,
}

impl SendData {
    fn encode(&self) -> Vec<u8> {
        let args = || {
            (
                self.user.tokenize(),
                self.recipient.tokenize(),
                self.chain.tokenize(),
                self.amount.tokenize(),
                self.nonce.tokenize(),
                self.data.tokenize(),
            )
        };
        // total_words includes the tuple indirection omitted at the root.
        let size = || (args().total_words() * 32).saturating_sub(32);
        let mut out = Vec::with_capacity(4 + size());
        out.extend(&[0x6d, 0xdd, 0xe3, 0x5e]);
        out.reserve(size());
        let args = args();
        let mut buffer = Encoder::with_capacity(args.total_words());
        // Six fixed-width heads. Append each tail only after all heads.
        buffer.push_offset(6);
        args.0.head_append(&mut buffer);
        buffer.bump_offset(args.0.tail_words());
        args.1.head_append(&mut buffer);
        buffer.bump_offset(args.1.tail_words());
        args.2.head_append(&mut buffer);
        buffer.bump_offset(args.2.tail_words());
        args.3.head_append(&mut buffer);
        buffer.bump_offset(args.3.tail_words());
        args.4.head_append(&mut buffer);
        buffer.bump_offset(args.4.tail_words());
        args.5.head_append(&mut buffer);
        buffer.bump_offset(args.5.tail_words());
        args.0.tail_append(&mut buffer);
        args.1.tail_append(&mut buffer);
        args.2.tail_append(&mut buffer);
        args.3.tail_append(&mut buffer);
        args.4.tail_append(&mut buffer);
        args.5.tail_append(&mut buffer);
        buffer.pop_offset();
        out.extend(buffer.into_bytes());
        out
    }
}

fn transfer(user: Address, amount: U256) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(68);
    bytes.extend(&[0xa9, 0x05, 0x9c, 0xbb]);
    bytes.extend(encode_sequence(&(user.tokenize(), amount.tokenize())));
    bytes
}

// The discriminant and offsets model the observed input ABI, not a
// source-level claim about the original Rust representation attributes.
#[repr(C)]
pub struct Destination {
    pub data: Bytes,
    pub recipient: B256,
    pub gas_limit: u64,
    pub nonce: u64,
    pub chain: u32,
}

#[repr(C)]
pub struct Native {
    pub amount: U256,
    pub user: Address,
}

#[repr(C)]
pub struct Erc20 {
    pub amount: U256,
    pub token: u64,
    pub destination: Option<Destination>,
    pub system_address: Address,
    pub contract: Address,
    pub user: Address,
}

#[repr(C)]
pub enum Transfer {
    Native(Native),
    Token(Erc20),
}

pub struct Request {
    pub input: Vec<u8>,
    pub caller: Address,
    pub to: Address,
    pub gas_limit: u64,
    pub kind: u8,
    pub value: U256,
}

const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(size_of::<Transfer>() == 200);
    assert!(size_of::<Destination>() == 88);
    assert!(size_of::<Option<Destination>>() == 88);
    assert!(offset_of!(Native, user) == 32);
    assert!(offset_of!(Erc20, destination) == 40);
    assert!(offset_of!(Erc20, system_address) == 128);
    assert!(offset_of!(Erc20, contract) == 148);
    assert!(offset_of!(Erc20, user) == 168);
    assert!(offset_of!(Destination, recipient) == 32);
    assert!(offset_of!(Destination, gas_limit) == 64);
    assert!(offset_of!(Destination, nonce) == 72);
    assert!(offset_of!(Destination, chain) == 80);
    assert!(size_of::<Request>() == 112);
    assert!(offset_of!(Request, input) == 0);
    assert!(offset_of!(Request, gas_limit) == 24);
    assert!(offset_of!(Request, value) == 32);
    assert!(offset_of!(Request, caller) == 64);
    assert!(offset_of!(Request, to) == 84);
    assert!(offset_of!(Request, kind) == 104);
};

const HYPE: Address = Address::repeat_byte(0x22);

#[inline(never)]
pub fn encode_request(item: &Transfer) -> Request {
    match item {
        Transfer::Native(t) => Request {
            value: t.amount,
            to: t.user,
            input: Vec::new(),
            caller: HYPE,
            gas_limit: 30_000,
            kind: 0,
        },
        Transfer::Token(t) => {
            let caller = t.system_address;
            let to = t.contract;
            let amount = t.amount;
            let user = t.user;
            let (input, gas_limit, kind) = match &t.destination {
                Some(d) => {
                    let recipient = d.recipient;
                    let chain = d.chain;
                    let gas_limit = d.gas_limit;
                    let nonce = d.nonce;
                    let call = SendData {
                        user,
                        recipient,
                        chain,
                        amount,
                        nonce,
                        data: d.data.clone(),
                    };
                    (call.encode(), gas_limit, 2)
                }
                None => (transfer(t.user, amount), 200_000, 1),
            };
            Request {
                input,
                caller,
                to,
                gas_limit,
                kind,
                value: U256::default(),
            }
        }
    }
}

fn main() {
    std::hint::black_box(encode_request as fn(&Transfer) -> Request);
    std::hint::black_box(system_transfer_115::push_word as fn(&mut Vec<B256>, B256));
}

#[cfg(test)]
mod tests;
