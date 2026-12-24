//! MIT. Executable check only: a small Keccak permutation behind the node's two entry points, one
//! balance and one storage slot.
use crate::*;
use std::sync::Mutex;

static BALANCE: Mutex<Option<U256>> = Mutex::new(None);
static SLOT: Mutex<([u64; 4], [u64; 4])> = Mutex::new(([0; 4], [0; 4]));

pub fn read_balance(_: &State, _: &Address, _: &Address) -> Option<U256> {
    *BALANCE.lock().unwrap()
}
#[no_mangle]
fn read_storage(_: &State, _: Address, key: U256) -> U256 {
    let (slot, value) = *SLOT.lock().unwrap();
    U256(if key.0 == slot { value } else { [0; 4] })
}

fn permute(a: &mut [u64; 25]) {
    let mut lfsr = 1u8;
    for _ in 0..24 {
        let c: [u64; 5] = std::array::from_fn(|x| (0..5).fold(0, |s, y| s ^ a[x + 5 * y]));
        for i in 0..25 {
            a[i] ^= c[(i % 5 + 4) % 5] ^ c[(i % 5 + 1) % 5].rotate_left(1);
        }
        let (mut x, mut y, mut lane) = (1, 0, a[1]);
        for t in 0..24u32 {
            (x, y) = (y, (2 * x + 3 * y) % 5);
            let next = a[x + 5 * y];
            a[x + 5 * y] = lane.rotate_left((t + 1) * (t + 2) / 2 % 64);
            lane = next;
        }
        for y in 0..5 {
            let r: [u64; 5] = std::array::from_fn(|x| a[x + 5 * y]);
            for x in 0..5 {
                a[x + 5 * y] = r[x] ^ (!r[(x + 1) % 5] & r[(x + 2) % 5]);
            }
        }
        for j in 0..7 {
            if lfsr & 1 != 0 {
                a[0] ^= 1 << ((1u32 << j) - 1);
            }
            lfsr = (lfsr << 1) ^ if lfsr & 0x80 != 0 { 0x71 } else { 0 };
        }
    }
}
#[no_mangle]
unsafe extern "C" fn KECCAK_ASM_SHA3_absorb(a: *mut [u64; 25], data: *const u8, mut len: usize, rate: usize) -> usize {
    let mut at = data;
    while len >= rate {
        for i in 0..rate / 8 {
            (*a)[i] ^= at.add(8 * i).cast::<u64>().read_unaligned();
        }
        permute(&mut *a);
        at = at.add(rate);
        len -= rate;
    }
    len
}
#[no_mangle]
unsafe extern "C" fn KECCAK_ASM_SHA3_squeeze(a: *mut [u64; 25], out: *mut u8, len: usize, _: usize) {
    std::ptr::copy_nonoverlapping(a.cast::<u8>(), out, len);
}

pub fn check() {
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    let state = State([0; 8]);
    let contract = Address([7; 20]);
    let (account, other) = (Address(std::array::from_fn(|i| i as u8 * 11)), Address([5; 20]));
    println!("empty {}", hex(&keccak256(&[])));
    println!("long {}", hex(&keccak256(&[3; 300])));
    println!("slot {}", hex(&balance_slot(&account).0));
    let value = [1, 2, 3, 4];
    for chain in [Chain::Local, Chain::Sandbox, Chain::Testnet, Chain::Mainnet] {
        for (n, slot) in [balance_slot(&account), TESTNET_SLOT, MAINNET_SLOT].into_iter().enumerate() {
            *SLOT.lock().unwrap() = (U256::from_be(slot.0).0, value);
            for (m, balance) in [None, Some(U256(value)), Some(U256([1, 2, 3, 5]))].into_iter().enumerate() {
                *BALANCE.lock().unwrap() = balance;
                let a = one(&state, contract, account, chain, [account]).map(|r| r[0].0);
                let b = one(&state, contract, account, chain, [other]).map(|r| r[0].0);
                let c = two(&state, contract, account, chain, [other, account]).is_some();
                println!("{} {n} {m} {a:?} {b:?} {c}", chain as u8);
            }
        }
    }
}
