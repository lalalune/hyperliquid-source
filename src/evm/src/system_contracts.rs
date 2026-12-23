//! Independently authored clean-room EVM runtime bytecode for the three HyperEVM system
//! contracts (`CoreWriter` `0x33..33`, `HypeSystem` `0x22..22`, `WHype` `0x55..55`).
//!
//! No bytes are extracted or transplanted from `artifacts/node/115/hl-node`. Each contract's
//! bytecode is assembled from named EVM opcodes implementing the observed public ABI surface:
//! - `HypeSystem` (`0x2222...2222`): receives native HYPE and emits
//!   `Received(address indexed user, uint256 amount)` (`RECEIVED_TOPIC`).
//! - `CoreWriter` (`0x3333...3333`): non-payable `sendRawAction(bytes)` (`0x17938e13`),
//!   emitting `RawAction(address indexed user, bytes data)` (`keccak256("RawAction(address,bytes)")`).
//! - `WHype` (`0x5555...5555`): standard WETH9-compatible wrapper supporting `deposit()`
//!   (`0xd0e30db0` + receive fallback), `balanceOf(address)` (`0x70a08231`),
//!   `withdraw(uint256)` (`0x2e1a7d4d`), and `transfer(address,uint256)` (`0xa9059cbb`).

use crate::deposit_logs::RECEIVED_TOPIC;
use crate::executor::raw_action_topic;
use crate::fork_state::{EvmAccountRecord, EvmStateAdapter};
use crate::keccak256;
use crate::system::{
    CORE_WRITER_ADDRESS, HYPER_EVM_SYSTEM_CONTRACTS, HYPE_SYSTEM_ADDRESS, WHYPE_SYSTEM_ADDRESS,
};

// Standard EVM opcodes used by the clean-room assembler below.
const STOP: u8 = 0x00;
const ADD: u8 = 0x01;
const SUB: u8 = 0x03;
const LT: u8 = 0x10;
const GT: u8 = 0x11;
const EQ: u8 = 0x14;
const ISZERO: u8 = 0x15;
const AND: u8 = 0x16;
const SHR: u8 = 0x1c;
const SHA3: u8 = 0x20;
const CALLER: u8 = 0x33;
const CALLVALUE: u8 = 0x34;
const CALLDATALOAD: u8 = 0x35;
const CALLDATASIZE: u8 = 0x36;
const CALLDATACOPY: u8 = 0x37;
const POP: u8 = 0x50;
const MSTORE: u8 = 0x52;
const SLOAD: u8 = 0x54;
const SSTORE: u8 = 0x55;
const JUMP: u8 = 0x56;
const JUMPI: u8 = 0x57;
const GAS: u8 = 0x5a;
const JUMPDEST: u8 = 0x5b;
const PUSH1: u8 = 0x60;
const PUSH2: u8 = 0x61;
const PUSH4: u8 = 0x63;
const PUSH32: u8 = 0x7f;
const DUP1: u8 = 0x80;
const DUP2: u8 = 0x81;
const DUP3: u8 = 0x82;
const SWAP1: u8 = 0x90;
const LOG2: u8 = 0xa2;
const CALL: u8 = 0xf1;
const RETURN: u8 = 0xf3;
const REVERT: u8 = 0xfd;

/// Tiny two-pass clean-room EVM bytecode builder with 2-byte jump labels.
struct EvmAsm {
    code: Vec<u8>,
    labels: Vec<Option<usize>>,
    fixups: Vec<(usize, usize)>,
}

impl EvmAsm {
    fn new() -> Self {
        Self { code: Vec::new(), labels: Vec::new(), fixups: Vec::new() }
    }

    fn label(&mut self) -> usize {
        let id = self.labels.len();
        self.labels.push(None);
        id
    }

    fn bind(&mut self, id: usize) {
        self.labels[id] = Some(self.code.len());
        self.code.push(JUMPDEST);
    }

    fn op(&mut self, b: u8) {
        self.code.push(b);
    }

    fn push1(&mut self, v: u8) {
        self.code.push(PUSH1);
        self.code.push(v);
    }

    fn push4(&mut self, v: [u8; 4]) {
        self.code.push(PUSH4);
        self.code.extend_from_slice(&v);
    }

    fn push32(&mut self, v: [u8; 32]) {
        self.code.push(PUSH32);
        self.code.extend_from_slice(&v);
    }

    fn push_label(&mut self, id: usize) {
        self.code.push(PUSH2);
        self.fixups.push((self.code.len(), id));
        self.code.extend_from_slice(&[0, 0]);
    }

    fn jump(&mut self, id: usize) {
        self.push_label(id);
        self.op(JUMP);
    }

    fn jumpi(&mut self, id: usize) {
        self.push_label(id);
        self.op(JUMPI);
    }

    fn revert(&mut self) {
        self.push1(0);
        self.push1(0);
        self.op(REVERT);
    }

    fn finish(mut self) -> Vec<u8> {
        for (pos, id) in self.fixups {
            let target = self.labels[id].expect("unbound label");
            let bytes = (target as u16).to_be_bytes();
            self.code[pos] = bytes[0];
            self.code[pos + 1] = bytes[1];
        }
        self.code
    }
}

/// Clean-room EVM bytecode for `HypeSystem` (`0x2222...2222`):
/// logs `Received(address indexed caller, uint256 callvalue)` and stops.
pub fn build_hype_system_bytecode() -> Vec<u8> {
    let mut a = EvmAsm::new();
    // mem[0..32] = CALLVALUE
    a.op(CALLVALUE);
    a.push1(0);
    a.op(MSTORE);
    // LOG2(offset=0, size=32, topic0=RECEIVED_TOPIC, topic1=CALLER)
    a.op(CALLER);
    a.push32(RECEIVED_TOPIC);
    a.push1(32);
    a.push1(0);
    a.op(LOG2);
    a.op(STOP);
    a.finish()
}

/// Clean-room EVM bytecode for `CoreWriter` (`0x3333...3333`):
/// non-payable `sendRawAction(bytes)` (`0x17938e13`) emitting
/// `RawAction(address indexed caller, bytes data)`.
pub fn build_core_writer_bytecode() -> Vec<u8> {
    let mut a = EvmAsm::new();
    let revert_lbl = a.label();

    // Non-payable: revert if CALLVALUE != 0
    a.op(CALLVALUE);
    a.jumpi(revert_lbl);

    // Need the 4-byte selector plus the ABI offset word.
    a.push1(36);
    a.op(CALLDATASIZE);
    a.op(LT);
    a.jumpi(revert_lbl);

    // Check selector == 0x17938e13 (sendRawAction(bytes))
    a.push1(0);
    a.op(CALLDATALOAD);
    a.push1(224);
    a.op(SHR);
    a.push4([0x17, 0x93, 0x8e, 0x13]);
    a.op(EQ);
    a.op(ISZERO);
    a.jumpi(revert_lbl);

    // Decode the `bytes` argument instead of copying calldata verbatim:
    // a valid non-canonical offset (e.g. 64) must still emit the canonical
    // RawAction log the block scan accepts, and truncated arguments revert
    // like the Solidity ABI decoder instead of logging malformed bytes.
    a.push1(4);
    a.op(CALLDATALOAD); // [offset]
    // The length word at 4 + offset must fit: offset <= CALLDATASIZE - 36.
    a.op(DUP1);
    a.push1(36);
    a.op(CALLDATASIZE);
    a.op(SUB);
    a.op(SWAP1);
    a.op(GT);
    a.jumpi(revert_lbl); // [offset]
    // len = CALLDATALOAD(4 + offset)
    a.op(DUP1);
    a.push1(4);
    a.op(ADD);
    a.op(CALLDATALOAD); // [len, offset]
    // The data at 36 + offset must fit: len <= CALLDATASIZE - 36 - offset.
    a.op(DUP1);
    a.op(DUP3);
    a.push1(36);
    a.op(ADD);
    a.op(CALLDATASIZE);
    a.op(SUB);
    a.op(SWAP1);
    a.op(GT);
    a.jumpi(revert_lbl); // [len, offset]

    // Canonical log data: mem[0..32] = 32, mem[32..64] = len, then the
    // argument bytes (memory past them is zero, supplying ABI padding).
    a.push1(32);
    a.push1(0);
    a.op(MSTORE);
    a.op(DUP1);
    a.push1(32);
    a.op(MSTORE); // [len, offset]
    a.op(DUP1);
    a.op(DUP3);
    a.push1(36);
    a.op(ADD);
    a.push1(64);
    a.op(CALLDATACOPY); // [len, offset]

    // LOG2(offset=0, size=64 + ceil32(len), topic0=RAW_ACTION_TOPIC, topic1=CALLER)
    a.push1(31);
    a.op(ADD);
    a.push32([
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xe0,
    ]);
    a.op(AND);
    a.push1(64);
    a.op(ADD);
    a.op(SWAP1);
    a.op(POP); // [log_len]
    a.op(CALLER); // [caller, log_len]
    a.push32(raw_action_topic()); // [topic0, caller, log_len]
    a.op(DUP3); // [log_len, topic0, caller, log_len]
    a.push1(0); // [0, log_len, topic0, caller, log_len]
    a.op(LOG2); // [log_len]
    a.op(POP);
    a.op(STOP);

    a.bind(revert_lbl);
    a.revert();
    a.finish()
}

/// Emit `slot = keccak256(abi.encode(addr_on_top, 0))` for Solidity `mapping(address => uint256)` at slot 0.
fn emit_balance_slot(a: &mut EvmAsm) {
    a.push1(0);
    a.op(MSTORE);
    a.push1(0);
    a.push1(32);
    a.op(MSTORE);
    a.push1(64);
    a.push1(0);
    a.op(SHA3);
}

/// Clean-room EVM bytecode for `WHype` (`0x5555...5555`), implementing WETH9 semantics:
/// - receive fallback / `deposit()` (`0xd0e30db0`): credit `balances[CALLER] += CALLVALUE`
/// - `balanceOf(address)` (`0x70a08231`): return 32-byte `balances[arg0]`
/// - `withdraw(uint256)` (`0x2e1a7d4d`): debit `balances[CALLER] -= wad` and send `wad` wei to `CALLER`
/// - `transfer(address,uint256)` (`0xa9059cbb`): move `wad` from `balances[CALLER]` to `balances[dst]`, return `true`
pub fn build_whype_bytecode() -> Vec<u8> {
    let mut a = EvmAsm::new();
    let do_deposit = a.label();
    let do_balance_of = a.label();
    let do_withdraw = a.label();
    let do_transfer = a.label();
    let do_revert = a.label();

    // Empty calldata -> receive() -> deposit
    a.op(CALLDATASIZE);
    a.op(ISZERO);
    a.jumpi(do_deposit);

    // Short calldata (< 4) -> revert
    a.push1(4);
    a.op(CALLDATASIZE);
    a.op(LT);
    a.jumpi(do_revert);

    // Load 4-byte selector onto stack
    a.push1(0);
    a.op(CALLDATALOAD);
    a.push1(224);
    a.op(SHR);

    // 0xd0e30db0: deposit()
    a.op(DUP1);
    a.push4([0xd0, 0xe3, 0x0d, 0xb0]);
    a.op(EQ);
    a.jumpi(do_deposit);

    // 0x70a08231: balanceOf(address)
    a.op(DUP1);
    a.push4([0x70, 0xa0, 0x82, 0x31]);
    a.op(EQ);
    a.jumpi(do_balance_of);

    // 0x2e1a7d4d: withdraw(uint256)
    a.op(DUP1);
    a.push4([0x2e, 0x1a, 0x7d, 0x4d]);
    a.op(EQ);
    a.jumpi(do_withdraw);

    // 0xa9059cbb: transfer(address,uint256)
    a.op(DUP1);
    a.push4([0xa9, 0x05, 0x9c, 0xbb]);
    a.op(EQ);
    a.jumpi(do_transfer);

    a.jump(do_revert);

    // ---- deposit() ----
    a.bind(do_deposit);
    a.op(CALLER);
    emit_balance_slot(&mut a);
    a.op(DUP1);
    a.op(SLOAD);
    a.op(CALLVALUE);
    a.op(ADD);
    a.op(SWAP1);
    a.op(SSTORE);
    a.op(STOP);

    // ---- balanceOf(address) ----
    a.bind(do_balance_of);
    a.op(CALLVALUE);
    a.jumpi(do_revert);
    a.push1(4);
    a.op(CALLDATALOAD);
    emit_balance_slot(&mut a);
    a.op(SLOAD);
    a.push1(0);
    a.op(MSTORE);
    a.push1(32);
    a.push1(0);
    a.op(RETURN);

    // ---- withdraw(uint256 wad) ----
    a.bind(do_withdraw);
    a.op(CALLVALUE);
    a.jumpi(do_revert);
    a.push1(4);
    a.op(CALLDATALOAD); // [wad]
    a.op(CALLER);
    emit_balance_slot(&mut a); // [slot, wad]
    a.op(DUP1);
    a.op(SLOAD); // [bal, slot, wad]
    a.op(DUP3); // [wad, bal, slot, wad]
    a.op(DUP2); // [bal, wad, bal, slot, wad]
    a.op(LT);
    a.jumpi(do_revert);
    a.op(DUP3); // [wad, bal, slot, wad]
    a.op(SWAP1); // [bal, wad, slot, wad]
    a.op(SUB); // [new_bal, slot, wad]
    a.op(SWAP1); // [slot, new_bal, wad]
    a.op(SSTORE); // [wad]
    a.push1(0);
    a.push1(0);
    a.push1(0);
    a.push1(0);
    a.op(0x84); // DUP5 -> wad
    a.op(CALLER);
    a.op(GAS);
    a.op(CALL);
    a.op(ISZERO);
    a.jumpi(do_revert);
    a.op(STOP);

    // ---- transfer(address dst, uint256 wad) ----
    a.bind(do_transfer);
    a.op(CALLVALUE);
    a.jumpi(do_revert);
    a.push1(36);
    a.op(CALLDATALOAD); // [wad]
    a.op(CALLER);
    emit_balance_slot(&mut a); // [src_slot, wad]
    a.op(DUP1);
    a.op(SLOAD); // [src_bal, src_slot, wad]
    a.op(DUP3);
    a.op(DUP2);
    a.op(LT);
    a.jumpi(do_revert);
    a.op(DUP3);
    a.op(SWAP1);
    a.op(SUB);
    a.op(SWAP1);
    a.op(SSTORE); // [wad]
    a.push1(4);
    a.op(CALLDATALOAD); // [dst, wad]
    emit_balance_slot(&mut a); // [dst_slot, wad]
    a.op(DUP1);
    a.op(SLOAD); // [dst_bal, dst_slot, wad]
    a.op(DUP3);
    a.op(ADD);
    a.op(SWAP1);
    a.op(SSTORE); // [wad]
    a.push1(1);
    a.push1(0);
    a.op(MSTORE);
    a.push1(32);
    a.push1(0);
    a.op(RETURN);

    a.bind(do_revert);
    a.revert();
    a.finish()
}

/// Independently authored runtime bytecode for a HyperEVM system contract address.
pub fn system_contract_code(address: &[u8; 20]) -> Option<Vec<u8>> {
    if *address == CORE_WRITER_ADDRESS {
        Some(build_core_writer_bytecode())
    } else if *address == HYPE_SYSTEM_ADDRESS {
        Some(build_hype_system_bytecode())
    } else if *address == WHYPE_SYSTEM_ADDRESS {
        Some(build_whype_bytecode())
    } else {
        None
    }
}

/// Install the independently authored runtime bytecodes (keyed by `keccak256`) at the three
/// HyperEVM system addresses (`0x33..33`, `0x22..22`, `0x55..55`), with nonce `1` and any
/// existing balance preserved.
pub fn install_system_contracts(state: &mut EvmStateAdapter) {
    for spec in HYPER_EVM_SYSTEM_CONTRACTS {
        let code = system_contract_code(&spec.address).expect("every spec has clean-room code");
        let hash = keccak256(&code);
        let balance = state.account(&spec.address).map_or(0, |a| a.balance);
        state.insert_code(hash, code);
        state.set_account(spec.address, EvmAccountRecord { nonce: 1, balance, code_hash: hash });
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
        assert_eq!((a.nonce, a.balance), (1, 77));
        assert_eq!(st.code_at(&CORE_WRITER_ADDRESS), Some(build_core_writer_bytecode().as_slice()));
        assert_eq!(st.code_at(&WHYPE_SYSTEM_ADDRESS), Some(build_whype_bytecode().as_slice()));
    }
}
