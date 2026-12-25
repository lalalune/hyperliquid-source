//! Independently authored runtime bytecode for the three HyperEVM system contracts: `CoreWriter` (`0x33..33`),
//! `HypeSystem` (`0x22..22`) and the wrapped HYPE of `0x55..55`.
//!
//! No bytes are extracted or transplanted from `artifacts/node/115/hl-node`. What is equal to node #115 is what a
//! caller can measure: outcome, gas, refund, returned data, logs and storage. The gas totals below were measured on the
//! target (`research/work-items/RE-011-i3918-system-contract-gas`); the assembler counts what the code spends and pads
//! each path to its total. Size, hash and bytes of the code differ, which `EXTCODESIZE`, `EXTCODEHASH`, `EXTCODECOPY`
//! and `eth_getCode` show.
//!
//! - `HypeSystem`: empty calldata emits `Received(address indexed user, uint256 amount)`, any other calldata reverts.
//! - `CoreWriter`: non-payable `sendRawAction(bytes)`, emits `RawAction(address indexed user, bytes data)`.
//! - Wrapped HYPE: WETH9 with name, symbol and decimals in slots 0 to 2, balances in slot 3 and allowances in slot 4.
//!   Calldata without a known selector is a deposit. `withdraw` sends with 2,300 gas.

use std::collections::BTreeMap;

use crate::deposit_logs::RECEIVED_TOPIC;
use crate::executor::raw_action_topic;
use crate::fork_state::{EvmAccountRecord, EvmStateAdapter};
use crate::keccak256;
use crate::system::{
    CORE_WRITER_ADDRESS, HYPER_EVM_SYSTEM_CONTRACTS, HYPE_SYSTEM_ADDRESS, WHYPE_SYSTEM_ADDRESS,
};

const ADD: u8 = 0x01;
const MUL: u8 = 0x02;
const SUB: u8 = 0x03;
const EXP: u8 = 0x0a;
const LT: u8 = 0x10;
const GT: u8 = 0x11;
const EQ: u8 = 0x14;
const ISZERO: u8 = 0x15;
const AND: u8 = 0x16;
const NOT: u8 = 0x19;
const SHR: u8 = 0x1c;
const SHA3: u8 = 0x20;
const CALLER: u8 = 0x33;
const CALLVALUE: u8 = 0x34;
const CALLDATALOAD: u8 = 0x35;
const CALLDATASIZE: u8 = 0x36;
const CALLDATACOPY: u8 = 0x37;
const RETURNDATASIZE: u8 = 0x3d;
const RETURNDATACOPY: u8 = 0x3e;
const SELFBALANCE: u8 = 0x47;
const POP: u8 = 0x50;
const MSTORE: u8 = 0x52;
const SLOAD: u8 = 0x54;
const SSTORE: u8 = 0x55;
const JUMP: u8 = 0x56;
const JUMPI: u8 = 0x57;
const JUMPDEST: u8 = 0x5b;
const PUSH0: u8 = 0x5f;
const DUP1: u8 = 0x80;
const DUP2: u8 = 0x81;
const DUP3: u8 = 0x82;
const DUP5: u8 = 0x84;
const SWAP1: u8 = 0x90;
const LOG2: u8 = 0xa2;
const LOG3: u8 = 0xa3;
const CALL: u8 = 0xf1;
const STOP: u8 = 0x00;
const RETURN: u8 = 0xf3;
const REVERT: u8 = 0xfd;

/// Gas of one opcode without what depends on its operands: memory, copied words, hashed words and logged bytes are
/// added with [`EvmAsm::spend`]. Slots and accounts count as warm, `SSTORE` as one that changes nothing and `CALL` as
/// one without value, so every total below is the one of a call where that holds.
fn gas_of(op: u8) -> u64 {
    match op {
        STOP | RETURN | REVERT => 0,
        JUMPDEST => 1,
        CALLER | CALLVALUE | CALLDATASIZE | RETURNDATASIZE | POP | PUSH0 => 2,
        MUL | SELFBALANCE => 5,
        JUMP => 8,
        JUMPI | EXP => 10,
        SHA3 => 30,
        SLOAD | SSTORE | CALL => 100,
        LOG2 => 3 * 375,
        LOG3 => 4 * 375,
        _ => 3,
    }
}

#[derive(Clone, Copy)]
struct Label(usize);

/// Two-pass assembler with 2-byte jump labels that counts gas along the way.
#[derive(Default)]
struct EvmAsm {
    code: Vec<u8>,
    gas: u64,
    labels: Vec<(Option<usize>, Option<u64>)>,
    fixups: Vec<(usize, usize)>,
    fails: Vec<(Label, u64)>,
}

impl EvmAsm {
    fn label(&mut self) -> Label {
        self.labels.push((None, None));
        Label(self.labels.len() - 1)
    }

    fn ops(&mut self, ops: &[u8]) {
        for &op in ops {
            self.gas += gas_of(op);
            self.code.push(op);
        }
    }

    fn spend(&mut self, gas: u64) {
        self.gas += gas;
    }

    fn push(&mut self, bytes: &[u8]) {
        self.ops(&[PUSH0 + bytes.len() as u8]);
        self.code.extend_from_slice(bytes);
    }

    fn push_label(&mut self, to: Label) {
        self.push(&[0, 0]);
        self.fixups.push((self.code.len() - 2, to.0));
    }

    fn jump_if(&mut self, to: Label) {
        self.push_label(to);
        self.ops(&[JUMPI]);
        self.labels[to.0].1 = Some(self.gas);
    }

    /// Continue at a label that one `jump_if` leads to.
    fn bind(&mut self, label: Label) {
        self.gas = self.labels[label.0].1.expect("a jump before the target");
        self.labels[label.0].0 = Some(self.code.len());
        self.ops(&[JUMPDEST]);
    }

    /// Go to a part that several ways with different totals share, after `total` gas.
    fn join(&mut self, to: Label, total: u64) {
        self.pad_to(total - 11);
        self.push_label(to);
        self.ops(&[JUMP]);
    }

    /// Start a shared part. Its gas counts from 0 and comes on top of the total of the way that was taken.
    fn bind_shared(&mut self, label: Label) {
        self.labels[label.0].0 = Some(self.code.len());
        self.gas = 0;
        self.ops(&[JUMPDEST]);
    }

    /// Revert without data if the top of the stack is not zero, after `total` gas in all.
    fn fail_if(&mut self, total: u64) {
        let to = self.label();
        self.jump_if(to);
        self.fails.push((to, total));
    }

    /// Spend gas until `total` is reached: `0 ** x` costs 50 for each byte of `x`, `JUMPDEST` costs 1.
    fn pad_to(&mut self, total: u64) {
        assert!(self.gas <= total, "{} spent, only {total} wanted", self.gas);
        while total - self.gas >= 67 {
            let bytes = ((total - self.gas - 17) / 50).min(32);
            self.push(&[0xff; 32][..bytes as usize]);
            self.ops(&[PUSH0, EXP, POP]);
            self.spend(50 * bytes);
        }
        while self.gas < total {
            self.ops(&[JUMPDEST]);
        }
    }

    fn finish(mut self) -> Vec<u8> {
        for (label, total) in std::mem::take(&mut self.fails) {
            self.bind(label);
            self.pad_to(total - 4);
            self.ops(&[PUSH0, PUSH0, REVERT]);
        }
        for (at, label) in self.fixups {
            let target = self.labels[label].0.expect("unbound label") as u16;
            self.code[at..at + 2].copy_from_slice(&target.to_be_bytes());
        }
        self.code
    }

    /// `[] -> [selector]`
    fn selector(&mut self) {
        self.ops(&[PUSH0, CALLDATALOAD]);
        self.push(&[224]);
        self.ops(&[SHR]);
    }

    /// `[] -> [argument]`
    fn argument(&mut self, n: u8) {
        self.push(&[4 + 32 * n]);
        self.ops(&[CALLDATALOAD]);
    }

    /// `[] -> [argument as an address]`, without the upper 96 bits, as the target ignores them.
    fn address_argument(&mut self, n: u8) {
        self.argument(n);
        self.push(&[0xff; 20]);
        self.ops(&[AND]);
    }

    /// `[key, slot] -> [keccak256(key, slot)]`, in the first two words of memory.
    fn mapping_slot(&mut self) {
        self.push(&[32]);
        self.ops(&[MSTORE, PUSH0, MSTORE]);
        self.push(&[64]);
        self.ops(&[PUSH0, SHA3]);
        self.spend(2 * 6);
    }

    /// `[owner] -> [slot of balanceOf[owner]]`
    fn balance_slot(&mut self) {
        self.push(&[3]);
        self.mapping_slot();
    }

    /// `[spender, owner] -> [slot of allowance[owner][spender]]`
    fn allowance_slot(&mut self) {
        self.push(&[4]);
        self.mapping_slot();
        self.mapping_slot();
    }

    /// `[wad, slot] -> [wad, slot, value]`, reverts after `total` gas if the value of the slot is less than `wad`.
    fn covered(&mut self, total: u64) {
        self.ops(&[DUP1, SLOAD, DUP3, DUP2, LT]);
        self.fail_if(total);
    }

    /// `[wad, slot, value] -> [wad, value - wad, slot]`
    fn less(&mut self) {
        self.ops(&[DUP3, SWAP1, SUB, SWAP1]);
    }

    /// `[wad, slot] -> [wad, value + wad, slot]`
    fn more(&mut self) {
        self.ops(&[DUP1, SLOAD, DUP3, ADD, SWAP1]);
    }

    /// `[topic2, topic1] -> []` for `LOG3`, `[topic1] -> []` for `LOG2`; the data is the first word of memory.
    fn event(&mut self, log: u8, signature: &[u8]) {
        self.push(&keccak256(signature));
        self.push(&[32]);
        self.ops(&[PUSH0, log]);
        self.spend(8 * 32);
    }

    /// `[word] -> []`, returns the word.
    fn return_word(&mut self, total: u64) {
        self.ops(&[PUSH0, MSTORE]);
        self.pad_to(total - 5);
        self.push(&[32]);
        self.ops(&[PUSH0, RETURN]);
    }
}

fn selector_of(function: &str) -> [u8; 4] {
    keccak256(function.as_bytes())[..4].try_into().unwrap()
}

/// `HypeSystem`: logs `Received(caller, value)`.
pub fn build_hype_system_bytecode() -> Vec<u8> {
    let mut a = EvmAsm::default();
    a.ops(&[CALLDATASIZE]);
    a.fail_if(40);
    a.ops(&[CALLVALUE, PUSH0, MSTORE, CALLER]);
    a.spend(3);
    a.push(&RECEIVED_TOPIC);
    a.push(&[32]);
    a.ops(&[PUSH0, LOG2]);
    a.spend(8 * 32);
    a.pad_to(1469);
    a.ops(&[STOP]);
    a.finish()
}

/// `CoreWriter`: `sendRawAction(bytes)` spends about 23,000 gas more than its log needs and emits
/// `RawAction(caller, data)`. Offsets and lengths outside the calldata revert.
pub fn build_core_writer_bytecode() -> Vec<u8> {
    let mut a = EvmAsm::default();
    a.ops(&[CALLVALUE]);
    a.fail_if(43);
    a.push(&[4]);
    a.ops(&[CALLDATASIZE, LT]);
    a.fail_if(68);
    a.selector();
    a.push(&selector_of("sendRawAction(bytes)"));
    a.ops(&[SUB]);
    a.fail_if(101);
    a.push(&[36]);
    a.ops(&[CALLDATASIZE, LT]);
    a.fail_if(195);
    a.argument(0); // [offset]
    a.ops(&[DUP1]);
    a.push(&[64]);
    a.ops(&[SHR]);
    a.fail_if(232);
    // The word of the length must end inside the calldata.
    a.ops(&[CALLDATASIZE, DUP2]);
    a.push(&[35]);
    a.ops(&[ADD, LT, ISZERO]);
    a.fail_if(292);
    a.push(&[4]);
    a.ops(&[ADD, DUP1, CALLDATALOAD, DUP1]); // [at, length, length]
    a.push(&[64]);
    a.ops(&[SHR]);
    a.fail_if(329);
    a.ops(&[SWAP1]);
    a.push(&[32]);
    a.ops(&[ADD]); // [length, data]
    a.ops(&[CALLDATASIZE, DUP3, DUP3, ADD, GT]);
    a.fail_if(383);
    // The log lies at 0x80: offset, length, data. The word after the data is touched too, which the price of the
    // memory shows. Seven words here; the copied words, their memory and their log bytes come on top of the total.
    a.push(&[32]);
    a.push(&[0x80]);
    a.ops(&[MSTORE, DUP2]);
    a.push(&[0xa0]);
    a.ops(&[MSTORE, DUP2, SWAP1]); // [length, length, data]
    a.push(&[0xc0]);
    a.ops(&[CALLDATACOPY, PUSH0, DUP2]); // [length, 0, length]
    a.push(&[0xc0]);
    a.ops(&[ADD, MSTORE]);
    a.spend(7 * 3);
    a.push(&[31]);
    a.ops(&[ADD]);
    a.push(&[31]);
    a.ops(&[NOT, AND]);
    a.push(&[64]);
    a.ops(&[ADD, CALLER, SWAP1]); // [caller, size]
    a.push(&raw_action_topic());
    a.ops(&[SWAP1]); // [caller, topic, size]
    a.push(&[0x80]);
    a.ops(&[LOG2]);
    a.spend(8 * 64);
    a.pad_to(24_913);
    a.ops(&[STOP]);
    a.finish()
}

/// Wrapped HYPE (`WETH9`). `transferFrom` spends no allowance if the caller moves its own tokens or the allowance is
/// `2^256 - 1`; the supply is the balance of the contract.
pub fn build_whype_bytecode() -> Vec<u8> {
    /// Gas of the deposit, which five ways with different totals share.
    const DEPOSIT: u64 = 1_730;
    let mut a = EvmAsm::default();
    let (deposit, known) = (a.label(), a.label());
    a.push(&[3]);
    a.ops(&[CALLDATASIZE, GT]);
    a.jump_if(known);
    a.join(deposit, 1_802 - DEPOSIT);

    // The selectors in order, in four groups. An unknown one is a deposit with the total of its group.
    a.bind(known);
    a.selector();
    let mut at = BTreeMap::new();
    let mut group = |a: &mut EvmAsm, functions: [&'static str; 3], deposits: u64| {
        for name in functions.into_iter().filter(|name| !name.is_empty()) {
            let to = a.label();
            a.ops(&[DUP1]);
            a.push(&selector_of(name));
            a.ops(&[EQ]);
            a.jump_if(to);
            at.insert(name, to);
        }
        a.join(deposit, deposits - DEPOSIT);
    };
    let below = |a: &mut EvmAsm, function: &str| {
        let to = a.label();
        a.push(&selector_of(function));
        a.ops(&[DUP2, LT]);
        a.jump_if(to);
        to
    };
    let lower_half = below(&mut a, "decimals()");
    let third = below(&mut a, "transfer(address,uint256)");
    group(&mut a, ["transfer(address,uint256)", "deposit()", "allowance(address,address)"], 1_935);
    a.bind(third);
    group(&mut a, ["decimals()", "balanceOf(address)", "symbol()"], 1_936);
    a.bind(lower_half);
    let first = below(&mut a, "totalSupply()");
    let second = ["totalSupply()", "transferFrom(address,address,uint256)", "withdraw(uint256)"];
    group(&mut a, second, 1_936);
    a.bind(first);
    group(&mut a, ["name()", "approve(address,uint256)", ""], 1_904);

    // The entry of a function that takes no value (reverts after `paid` gas) and wants `words` arguments (`short`).
    let entry = |a: &mut EvmAsm, name: &str, paid: u64, words: u8, short: u64| {
        a.bind(at[name]);
        a.ops(&[CALLVALUE]);
        a.fail_if(paid);
        if words > 0 {
            a.push(&[4 + 32 * words]);
            a.ops(&[CALLDATASIZE, LT]);
            a.fail_if(short);
        }
    };

    a.bind(at["deposit()"]);
    a.join(deposit, 1_902 - DEPOSIT);
    a.bind_shared(deposit);
    a.ops(&[CALLVALUE, CALLER]);
    a.balance_slot();
    a.spend(2 * 3);
    a.more(); // [value, balance + value, slot]
    a.pad_to(DEPOSIT - 1_444 - 100);
    a.ops(&[SSTORE, PUSH0, MSTORE, CALLER]);
    a.event(LOG2, b"Deposit(address,uint256)");
    a.pad_to(DEPOSIT);
    a.ops(&[STOP]);

    for (name, slot, paid, total) in [("name()", 0, 147, 1_015), ("symbol()", 1, 190, 1_058)] {
        // The slot holds the text and twice its length in the last byte, as the installer writes it.
        entry(&mut a, name, paid, 0, 0);
        a.push(&[32]);
        a.ops(&[PUSH0, MSTORE]);
        a.push(&[slot]);
        a.ops(&[SLOAD, DUP1]);
        a.push(&[0xff]);
        a.ops(&[AND]);
        a.push(&[1]);
        a.ops(&[SHR]);
        a.push(&[32]);
        a.ops(&[MSTORE]);
        a.push(&[0xff]);
        a.ops(&[NOT, AND]);
        a.push(&[64]);
        a.ops(&[MSTORE]);
        a.spend(3 * 3);
        a.pad_to(total - 5);
        a.push(&[96]);
        a.ops(&[PUSH0, RETURN]);
    }

    entry(&mut a, "decimals()", 146, 0, 0);
    a.push(&[2]);
    a.ops(&[SLOAD]);
    a.push(&[0xff]);
    a.ops(&[AND]);
    a.spend(3);
    a.return_word(336);

    entry(&mut a, "totalSupply()", 146, 0, 0);
    a.ops(&[SELFBALANCE]);
    a.spend(3);
    a.return_word(223);

    entry(&mut a, "balanceOf(address)", 168, 1, 210);
    a.address_argument(0);
    a.balance_slot();
    a.spend(2 * 3);
    a.ops(&[SLOAD]);
    a.return_word(457);

    entry(&mut a, "allowance(address,address)", 189, 2, 231);
    a.address_argument(1);
    a.address_argument(0);
    a.allowance_slot();
    a.spend(2 * 3);
    a.ops(&[SLOAD]);
    a.return_word(571);

    entry(&mut a, "approve(address,uint256)", 169, 2, 211);
    a.argument(1);
    a.address_argument(0);
    a.ops(&[CALLER]);
    a.allowance_slot(); // [wad, slot]
    a.spend(2 * 3);
    a.pad_to(2_399 - 1_894 - 100);
    a.ops(&[SSTORE]);
    a.argument(1);
    a.ops(&[PUSH0, MSTORE]);
    a.address_argument(0);
    a.ops(&[CALLER]);
    a.event(LOG3, b"Approval(address,address,uint256)");
    a.push(&[1]);
    a.return_word(2_399);

    entry(&mut a, "transfer(address,uint256)", 145, 2, 187);
    a.argument(1);
    a.ops(&[CALLER]);
    a.balance_slot();
    a.spend(2 * 3);
    a.covered(452);
    a.less();
    a.ops(&[SSTORE]); // [wad]
    a.address_argument(0);
    a.balance_slot();
    a.more();
    a.pad_to(3_001 - 1_914 - 100);
    a.ops(&[SSTORE, PUSH0, MSTORE]);
    a.address_argument(0);
    a.ops(&[CALLER]);
    a.event(LOG3, b"Transfer(address,address,uint256)");
    a.push(&[1]);
    a.return_word(3_001);

    entry(&mut a, "withdraw(uint256)", 190, 1, 232);
    a.argument(0);
    a.ops(&[CALLER]);
    a.balance_slot();
    a.spend(2 * 3);
    a.covered(443);
    a.less();
    a.pad_to(2_364 - 1_637 - 100);
    a.ops(&[SSTORE]); // [wad]
    // A value brings the receiver 2,300 gas; without one the call gives as much.
    a.ops(&[PUSH0, PUSH0, PUSH0, PUSH0, DUP5, CALLER, DUP2, ISZERO]);
    a.push(&2_300u16.to_be_bytes());
    a.ops(&[MUL]);
    a.pad_to(2_364 - 1_490 - 100);
    a.ops(&[CALL, ISZERO]);
    let refused = a.label();
    a.jump_if(refused);
    a.ops(&[PUSH0, MSTORE, CALLER]);
    a.event(LOG2, b"Withdrawal(address,uint256)");
    a.pad_to(2_364);
    a.ops(&[STOP]);
    // The caller gets what the receiver returned. The target has three words of memory by now.
    a.bind(refused);
    a.ops(&[PUSH0]);
    a.push(&[64]);
    a.ops(&[MSTORE]);
    a.spend(3);
    a.pad_to(REFUSED - 15);
    a.ops(&[RETURNDATASIZE, PUSH0, PUSH0, RETURNDATACOPY, RETURNDATASIZE, PUSH0, REVERT]);

    /// Gas of what the three ways through `transferFrom` share.
    const MOVE: u64 = 2_550;
    entry(&mut a, "transferFrom(address,address,uint256)", 168, 3, 210);
    let (own, unlimited, moved) = (a.label(), a.label(), a.label());
    a.argument(2);
    a.address_argument(0);
    a.balance_slot();
    a.spend(2 * 3);
    a.covered(476); // [wad, slot, balance]
    a.address_argument(0);
    a.ops(&[CALLER, EQ]);
    a.jump_if(own);
    a.ops(&[POP, POP, CALLER]);
    a.address_argument(0);
    a.allowance_slot();
    a.covered(1_061);
    a.ops(&[DUP1, NOT, ISZERO]);
    a.jump_if(unlimited);
    a.less();
    a.ops(&[SSTORE]);
    a.join(moved, 3_900 - MOVE);
    for (way, total) in [(unlimited, 3_264), (own, 3_004)] {
        a.bind(way);
        a.ops(&[POP, POP]);
        a.join(moved, total - MOVE);
    }
    a.bind_shared(moved); // [wad]
    a.address_argument(0);
    a.balance_slot();
    a.ops(&[DUP1, SLOAD]);
    a.less();
    a.ops(&[SSTORE]);
    a.address_argument(1);
    a.balance_slot();
    a.more();
    a.pad_to(MOVE - 1_893 - 100);
    a.ops(&[SSTORE, PUSH0, MSTORE]);
    a.address_argument(1);
    a.address_argument(0);
    a.event(LOG3, b"Transfer(address,address,uint256)");
    a.push(&[1]);
    a.return_word(MOVE);
    a.finish()
}

/// Gas of a `withdraw` whose receiver fails, without what the receiver spent.
const REFUSED: u64 = 925;

/// Independently authored runtime bytecode for a HyperEVM system contract address.
pub fn system_contract_code(address: &[u8; 20]) -> Option<Vec<u8>> {
    match *address {
        CORE_WRITER_ADDRESS => Some(build_core_writer_bytecode()),
        HYPE_SYSTEM_ADDRESS => Some(build_hype_system_bytecode()),
        WHYPE_SYSTEM_ADDRESS => Some(build_whype_bytecode()),
        _ => None,
    }
}

/// The slots that the installer of #115 (`0x434d2c0`) writes for wrapped HYPE: name, symbol, decimals.
fn whype_slots() -> [[u8; 32]; 3] {
    let text = |s: &str| {
        let mut word = [0; 32];
        word[..s.len()].copy_from_slice(s.as_bytes());
        word[31] = 2 * s.len() as u8;
        word
    };
    let mut decimals = [0; 32];
    decimals[31] = 18;
    [text("Wrapped HYPE"), text("WHYPE"), decimals]
}

/// Install the three contracts as `0x434d2c0` does: the code (keyed by `keccak256`) goes to an account that keeps its
/// nonce and balance, and a new one starts with nonce 0. Wrapped HYPE gets its first three slots only
/// when the installer creates or repairs the contract.
pub fn install_system_contracts(state: &mut EvmStateAdapter) {
    for spec in HYPER_EVM_SYSTEM_CONTRACTS {
        let code = system_contract_code(&spec.address).expect("every spec has clean-room code");
        let code_hash = keccak256(&code);
        let account = state.account(&spec.address);
        // The early return at 0x434d518 bypasses even the wrapped-token slot writes.
        if account.is_some_and(|a| a.code_hash == code_hash)
            && state.code_by_hash(&code_hash) == Some(code.as_slice())
        {
            continue;
        }
        let (nonce, balance) = account.map_or((0, 0), |a| (a.nonce, a.balance));
        state.store_contract_code(code_hash, code);
        state.set_account(spec.address, EvmAccountRecord { nonce, balance, code_hash });
        if spec.address == WHYPE_SYSTEM_ADDRESS {
            for (slot, value) in whype_slots().into_iter().enumerate() {
                let mut key = [0; 32];
                key[31] = slot as u8;
                state.sstore(spec.address, key, value);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn install_is_idempotent_and_preserves_balance() {
        let mut st = EvmStateAdapter::new();
        st.set_account(
            HYPE_SYSTEM_ADDRESS,
            EvmAccountRecord { nonce: 0, balance: 77, code_hash: [0; 32] },
        );
        install_system_contracts(&mut st);
        let once = st.clone();
        install_system_contracts(&mut st);
        assert_eq!(st, once);
        let a = st.account(&HYPE_SYSTEM_ADDRESS).unwrap();
        assert_eq!((a.nonce, a.balance), (0, 77));
        assert_eq!(st.code_at(&CORE_WRITER_ADDRESS), Some(build_core_writer_bytecode().as_slice()));
        assert_eq!(st.code_at(&WHYPE_SYSTEM_ADDRESS), Some(build_whype_bytecode().as_slice()));
    }
}
