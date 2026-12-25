//! HyperEVM bytecode interpreter (the `revm-interpreter` role in node #115).
//!
//! Semantics follow the Cancun/Prague opcode and gas schedule that the node's `revm` build
//! selects through [`HyperEvmSpecId`] (`0x433dc40`: Paris/Cancun/Prague/Osaka/Amsterdam).
//! Everything here is independently authored from the public EVM specification (EIP-150,
//! 161, 170, 1014, 1153, 1559, 2200, 2929, 3198, 3529, 3541, 3651, 3855, 3860, 5656, 6780);
//! it is not a transcription of node code. See `src/evm/README.md` for the explicit list of
//! what is and is not established against node #115.

use std::rc::Rc;
use std::time::{Duration, Instant};

use crate::db_adapter::{EvmDatabase, KECCAK_EMPTY};
use crate::fork_state::HyperEvmSpecId;
use crate::journal::{Journal, Log, TransferError};
use crate::precompile_error::PrecompileError;
use crate::u256::U256;
use crate::{keccak256, Address, B256};

pub const MAX_CALL_DEPTH: usize = 1024;
pub const STACK_LIMIT: usize = 1024;
/// EIP-170.
pub const MAX_CODE_SIZE: usize = 24_576;
/// EIP-3860 (`2 * MAX_CODE_SIZE`).
pub const MAX_INITCODE_SIZE: usize = 2 * MAX_CODE_SIZE;
const CODE_DEPOSIT_GAS: u64 = 200;
const COLD_ACCOUNT_ACCESS: u64 = 2_600;
const COLD_SLOAD: u64 = 2_100;
const WARM_ACCESS: u64 = 100;
/// The part of an opcode's price that #115's loop takes before it calls the handler (`0x4340af9`, a u16 per
/// opcode; `RE-011-i3918-transaction-execution`). Without that much gas the frame is out of gas, whatever the
/// stack holds and even if the fork does not have the opcode. The handlers below charge the whole price.
#[rustfmt::skip]
const FIRST_GAS: [u16; 256] = [
    0, 3, 5, 3, 5, 5, 5, 5, 8, 8, 10, 5, 0, 0, 0, 0,
    3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 5, 0,
    30, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    2, 100, 2, 2, 2, 3, 2, 3, 2, 3, 2, 100, 100, 2, 3, 100,
    20, 2, 2, 2, 2, 2, 2, 5, 2, 3, 2, 2, 0, 0, 0, 0,
    2, 3, 3, 3, 100, 0, 8, 10, 2, 2, 2, 1, 100, 100, 3, 2,
    3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3,
    3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3,
    3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3,
    3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3,
    375, 375, 375, 375, 375, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 3, 3, 3, 0, 0, 0, 0, 0, 0, 0,
    0, 100, 100, 0, 100, 0, 0, 0, 0, 0, 100, 0, 0, 0, 0, 5000,
];
const CALL_STIPEND: u64 = 2_300;

/// Block-level execution context visible to opcodes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BlockContext {
    pub number: u64,
    pub timestamp: u64,
    pub coinbase: Address,
    pub gas_limit: u64,
    pub base_fee: U256,
    pub prevrandao: B256,
    pub chain_id: u64,
    /// `BLOBBASEFEE` (EIP-7516). No block of HyperEVM carries blobs; the minimum price is `1`.
    pub blob_base_fee: U256,
    pub spec: HyperEvmSpecId,
}

/// Transaction-level context visible to opcodes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExecContext {
    pub block: BlockContext,
    pub origin: Address,
    /// Effective gas price (`GASPRICE`).
    pub gas_price: U256,
    /// `BLOBHASH`: only simulations can have blobs.
    pub blob_hashes: Vec<B256>,
    /// Only simulations have a limit.
    pub time_limit: Option<TimeLimit>,
}

/// The time after which #115 gives up a simulation (`RE-012-i11361-simulation-run`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TimeLimit {
    pub start: Instant,
    pub limit: Duration,
}

/// Steps from one look at the clock to the next in the opcode loop `0x22d9070`. All frames of a
/// transaction count together.
const STEPS_PER_CLOCK_READ: u64 = 1_024;

/// Why a frame stopped abnormally. All gas of the frame is consumed (except where noted
/// on [`CallOutcome`]).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Halt {
    OutOfGas,
    /// Not enough gas for the memory (status `0x21` of #115, `RE-012-i11361-out-of-gas-kinds`).
    MemoryOutOfGas,
    /// Not enough gas for a precompile (`0x23`).
    PrecompileOutOfGas,
    /// A memory offset or length of more than 64 bits (`0x24`).
    InvalidOperand,
    InvalidOpcode(u8),
    StackUnderflow,
    StackOverflow,
    InvalidJump,
    /// State-modifying opcode inside a `STATICCALL` context.
    WriteProtection,
    /// `RETURNDATACOPY` outside the return buffer.
    OutOfOffset,
    CallTooDeep,
    InsufficientBalance,
    CreateCollision,
    CreateContractSizeLimit,
    CreateInitCodeSizeLimit,
    CreateContractStartingWithEF,
    NonceOverflow,
    /// A precompile refused its input. The reason is known only for the transaction's own call.
    PrecompileFailure(Option<PrecompileError>),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExitKind {
    Success,
    Revert,
    Halt(Halt),
}

/// Errors that abort block building instead of failing one frame.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Fatal {
    /// A precompile that has no reconstructed implementation was called.
    UnimplementedPrecompile(Address),
    /// The transaction reached this [`TimeLimit`].
    TimeLimit(Duration),
}

enum Stop {
    Halt(Halt),
    Fatal(Fatal),
}

impl From<Halt> for Stop {
    fn from(h: Halt) -> Self {
        Stop::Halt(h)
    }
}

impl From<Fatal> for Stop {
    fn from(f: Fatal) -> Self {
        Stop::Fatal(f)
    }
}

/// Result of a precompile invocation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PrecompileResult {
    Ok { gas_used: u64, output: Vec<u8> },
    OutOfGas,
    /// The input was refused, with the reason if #115 reports one (`0x2a6aef2`).
    Failed(Option<PrecompileError>),
}

/// Precompile routing (`revm` `PrecompileProvider` role).
pub trait Precompiles {
    fn is_precompile(&self, address: &Address) -> bool;
    fn run(
        &mut self,
        address: &Address,
        input: &[u8],
        gas_limit: u64,
    ) -> Result<PrecompileResult, Fatal>;
}

/// No precompiles at all (every address is an ordinary account).
pub struct NoPrecompiles;

impl Precompiles for NoPrecompiles {
    fn is_precompile(&self, _: &Address) -> bool {
        false
    }

    fn run(&mut self, address: &Address, _: &[u8], _: u64) -> Result<PrecompileResult, Fatal> {
        Err(Fatal::UnimplementedPrecompile(*address))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CallKind {
    Call,
    CallCode,
    DelegateCall,
    StaticCall,
}

#[derive(Clone, Debug)]
pub struct CallInputs {
    pub kind: CallKind,
    pub caller: Address,
    /// Account whose storage/balance context the code runs in.
    pub target: Address,
    /// Account whose code runs.
    pub code_address: Address,
    /// Value visible to `CALLVALUE`.
    pub value: U256,
    /// Whether `value` is actually moved (false for `DELEGATECALL`/`STATICCALL`).
    pub transfers_value: bool,
    pub input: Rc<Vec<u8>>,
    pub gas: u64,
    pub is_static: bool,
    pub depth: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CreateScheme {
    Create,
    Create2 { salt: U256 },
}

#[derive(Clone, Debug)]
pub struct CreateInputs {
    pub caller: Address,
    pub value: U256,
    pub init_code: Vec<u8>,
    pub gas: u64,
    pub scheme: CreateScheme,
    pub depth: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CallOutcome {
    pub kind: ExitKind,
    pub gas_left: u64,
    pub output: Vec<u8>,
    pub created: Option<Address>,
}

impl CallOutcome {
    fn halt(h: Halt) -> Self {
        Self { kind: ExitKind::Halt(h), gas_left: 0, output: Vec::new(), created: None }
    }

    /// A failure that happened before any gas was spent by the callee.
    fn refused(h: Halt, gas: u64) -> Self {
        Self { kind: ExitKind::Halt(h), gas_left: gas, output: Vec::new(), created: None }
    }

    pub fn is_success(&self) -> bool {
        self.kind == ExitKind::Success
    }
}

struct Frame {
    code: Rc<Vec<u8>>,
    jumpdests: Vec<bool>,
    pc: usize,
    stack: Vec<U256>,
    memory: Vec<u8>,
    gas: u64,
    address: Address,
    caller: Address,
    value: U256,
    input: Rc<Vec<u8>>,
    is_static: bool,
    depth: usize,
    return_data: Vec<u8>,
}

enum Flow {
    Continue,
    Exit(ExitKind, Vec<u8>),
}

impl Frame {
    #[allow(clippy::too_many_arguments)]
    fn new(
        code: Rc<Vec<u8>>,
        gas: u64,
        address: Address,
        caller: Address,
        value: U256,
        input: Rc<Vec<u8>>,
        is_static: bool,
        depth: usize,
    ) -> Self {
        let jumpdests = analyze_jumpdests(&code);
        Self {
            code,
            jumpdests,
            pc: 0,
            stack: Vec::with_capacity(32),
            memory: Vec::new(),
            gas,
            address,
            caller,
            value,
            input,
            is_static,
            depth,
            return_data: Vec::new(),
        }
    }

    fn charge(&mut self, gas: u64) -> Result<(), Halt> {
        if self.gas < gas {
            self.gas = 0;
            return Err(Halt::OutOfGas);
        }
        self.gas -= gas;
        Ok(())
    }

    fn pop(&mut self) -> Result<U256, Halt> {
        self.stack.pop().ok_or(Halt::StackUnderflow)
    }

    fn push(&mut self, v: U256) -> Result<(), Halt> {
        if self.stack.len() >= STACK_LIMIT {
            return Err(Halt::StackOverflow);
        }
        self.stack.push(v);
        Ok(())
    }

    fn need(&self, n: usize) -> Result<(), Halt> {
        if self.stack.len() < n {
            Err(Halt::StackUnderflow)
        } else {
            Ok(())
        }
    }

    /// Charge for and perform memory expansion so that `[offset, offset+len)` is addressable.
    fn grow(&mut self, offset: usize, len: usize) -> Result<(), Halt> {
        if len == 0 {
            return Ok(());
        }
        let end = offset.checked_add(len).filter(|end| *end <= 1 << 32).ok_or(Halt::MemoryOutOfGas)?;
        let new_words = end.div_ceil(32) as u64;
        let cur_words = (self.memory.len() / 32) as u64;
        if new_words > cur_words {
            let cost = memory_cost(new_words) - memory_cost(cur_words);
            self.charge(cost).map_err(|_| Halt::MemoryOutOfGas)?;
            self.memory.resize(new_words as usize * 32, 0);
        }
        Ok(())
    }

    /// Pop-ready `(offset, len)` words to a checked, already-grown range. A zero length
    /// ignores the offset entirely.
    fn range(&mut self, offset: U256, len: U256) -> Result<(usize, usize), Halt> {
        self.priced_range(offset, len, 0)
    }

    /// As `range`, with a price for each word of `len`. As in #115, it is paid after the check of
    /// the length and before that of the offset: the first failure names the halt.
    fn priced_range(&mut self, offset: U256, len: U256, per_word: u64) -> Result<(usize, usize), Halt> {
        let len = self.priced_length(len, per_word)?;
        if len == 0 {
            return Ok((0, 0));
        }
        let offset = operand(offset)?;
        self.grow(offset, len)?;
        Ok((offset, len))
    }

    fn priced_length(&mut self, len: U256, per_word: u64) -> Result<usize, Halt> {
        let len = operand(len)?;
        self.charge(per_word.saturating_mul(words(len)))?;
        Ok(len)
    }
}

/// A memory offset or length.
fn operand(word: U256) -> Result<usize, Halt> {
    word.to_u64().map(|word| word as usize).ok_or(Halt::InvalidOperand)
}

fn memory_cost(words: u64) -> u64 {
    3 * words + words * words / 512
}

fn words(len: usize) -> u64 {
    (len as u64).div_ceil(32)
}

fn analyze_jumpdests(code: &[u8]) -> Vec<bool> {
    let mut jd = vec![false; code.len()];
    let mut i = 0;
    while i < code.len() {
        let op = code[i];
        if op == 0x5b {
            jd[i] = true;
        }
        i += if (0x60..=0x7f).contains(&op) { 1 + (op - 0x5f) as usize } else { 1 };
    }
    jd
}

/// `keccak256(rlp([sender, nonce]))[12..]`.
pub fn create_address(sender: &Address, nonce: u64) -> Address {
    let mut nonce_rlp = Vec::new();
    if nonce == 0 {
        nonce_rlp.push(0x80);
    } else if nonce < 0x80 {
        nonce_rlp.push(nonce as u8);
    } else {
        let be = nonce.to_be_bytes();
        let skip = be.iter().take_while(|&&b| b == 0).count();
        nonce_rlp.push(0x80 + (8 - skip) as u8);
        nonce_rlp.extend_from_slice(&be[skip..]);
    }
    let mut payload = Vec::with_capacity(21 + nonce_rlp.len());
    payload.push(0x94);
    payload.extend_from_slice(sender);
    payload.extend_from_slice(&nonce_rlp);
    let mut out = vec![0xc0 + payload.len() as u8];
    out.extend_from_slice(&payload);
    let h = keccak256(&out);
    let mut a = [0u8; 20];
    a.copy_from_slice(&h[12..]);
    a
}

/// `keccak256(0xff ++ sender ++ salt ++ keccak256(init_code))[12..]` (EIP-1014).
pub fn create2_address(sender: &Address, salt: &U256, init_code: &[u8]) -> Address {
    let mut buf = Vec::with_capacity(85);
    buf.push(0xff);
    buf.extend_from_slice(sender);
    buf.extend_from_slice(&salt.to_be_bytes());
    buf.extend_from_slice(&keccak256(init_code));
    let h = keccak256(&buf);
    let mut a = [0u8; 20];
    a.copy_from_slice(&h[12..]);
    a
}

pub struct Machine<'a, D: EvmDatabase + ?Sized> {
    pub journal: Journal<'a, D>,
    pub ctx: &'a ExecContext,
    pub precompiles: &'a mut dyn Precompiles,
    steps: u64,
}

impl<'a, D: EvmDatabase + ?Sized> Machine<'a, D> {
    pub fn new(
        journal: Journal<'a, D>,
        ctx: &'a ExecContext,
        precompiles: &'a mut dyn Precompiles,
    ) -> Self {
        Self { journal, ctx, precompiles, steps: 0 }
    }

    fn cancun(&self) -> bool {
        self.ctx.block.spec.has_cancun_features()
    }

    fn check_time(&self) -> Result<(), Fatal> {
        match self.ctx.time_limit {
            Some(time) if time.start.elapsed() >= time.limit => Err(Fatal::TimeLimit(time.limit)),
            _ => Ok(()),
        }
    }

    // ---- calls -------------------------------------------------------------------------

    pub fn call(&mut self, inp: CallInputs) -> Result<CallOutcome, Fatal> {
        self.check_time()?;
        let outcome = self.call_frame(inp)?;
        self.check_time()?;
        Ok(outcome)
    }

    fn call_frame(&mut self, inp: CallInputs) -> Result<CallOutcome, Fatal> {
        if inp.depth > MAX_CALL_DEPTH {
            return Ok(CallOutcome::refused(Halt::CallTooDeep, inp.gas));
        }
        let cp = self.journal.checkpoint();
        // Without a value the target is still touched, also by STATICCALL.
        if inp.transfers_value {
            let to = if inp.kind == CallKind::CallCode { inp.caller } else { inp.target };
            match self.journal.transfer(&inp.caller, &to, inp.value) {
                Ok(()) => {}
                Err(e) => {
                    self.journal.revert(cp);
                    let h = match e {
                        TransferError::InsufficientBalance => Halt::InsufficientBalance,
                        TransferError::BalanceOverflow => Halt::InsufficientBalance,
                    };
                    return Ok(CallOutcome::refused(h, inp.gas));
                }
            }
        }

        if self.precompiles.is_precompile(&inp.code_address) {
            let out = self.precompiles.run(&inp.code_address, &inp.input, inp.gas)?;
            return Ok(match out {
                PrecompileResult::Ok { gas_used, output } if gas_used <= inp.gas => CallOutcome {
                    kind: ExitKind::Success,
                    gas_left: inp.gas - gas_used,
                    output,
                    created: None,
                },
                PrecompileResult::Ok { .. } | PrecompileResult::OutOfGas => {
                    self.journal.revert(cp);
                    CallOutcome::halt(Halt::PrecompileOutOfGas)
                }
                PrecompileResult::Failed(error) => {
                    self.journal.revert(cp);
                    CallOutcome::halt(Halt::PrecompileFailure(error.filter(|_| inp.depth == 0)))
                }
            });
        }

        let code = self.journal.code(&inp.code_address);
        if code.is_empty() {
            return Ok(CallOutcome {
                kind: ExitKind::Success,
                gas_left: inp.gas,
                output: Vec::new(),
                created: None,
            });
        }
        let mut frame = Frame::new(
            code,
            inp.gas,
            inp.target,
            inp.caller,
            inp.value,
            inp.input,
            inp.is_static,
            inp.depth,
        );
        let (kind, output) = self.run(&mut frame)?;
        if kind != ExitKind::Success {
            self.journal.revert(cp);
        }
        let gas_left = match kind {
            ExitKind::Halt(_) => 0,
            _ => frame.gas,
        };
        Ok(CallOutcome { kind, gas_left, output, created: None })
    }

    pub fn create(&mut self, inp: CreateInputs) -> Result<CallOutcome, Fatal> {
        if inp.depth > MAX_CALL_DEPTH {
            return Ok(CallOutcome::refused(Halt::CallTooDeep, inp.gas));
        }
        if self.journal.balance(&inp.caller) < inp.value {
            return Ok(CallOutcome::refused(Halt::InsufficientBalance, inp.gas));
        }
        let Some(nonce) = self.journal.bump_nonce(&inp.caller) else {
            return Ok(CallOutcome::refused(Halt::NonceOverflow, inp.gas));
        };
        let address = match inp.scheme {
            CreateScheme::Create => create_address(&inp.caller, nonce),
            CreateScheme::Create2 { salt } => {
                create2_address(&inp.caller, &salt, &inp.init_code)
            }
        };
        self.journal.warm_address(&address);

        let cp = self.journal.checkpoint();
        // Collision: target has a nonce or code.
        let info = self.journal.info(&address);
        if info.nonce != 0 || info.code_hash != KECCAK_EMPTY {
            return Ok(CallOutcome::halt(Halt::CreateCollision));
        }
        self.journal.create_account(&address);
        if self.journal.transfer(&inp.caller, &address, inp.value).is_err() {
            self.journal.revert(cp);
            return Ok(CallOutcome::refused(Halt::InsufficientBalance, inp.gas));
        }
        let mut frame = Frame::new(
            Rc::new(inp.init_code),
            inp.gas,
            address,
            inp.caller,
            inp.value,
            Rc::new(Vec::new()),
            false,
            inp.depth,
        );
        self.check_time()?;
        let (kind, output) = self.run(&mut frame)?;
        self.check_time()?;
        match kind {
            ExitKind::Success => {
                let len = output.len();
                let halt = if len > MAX_CODE_SIZE {
                    Some(Halt::CreateContractSizeLimit)
                } else if output.first() == Some(&0xef) {
                    Some(Halt::CreateContractStartingWithEF)
                } else if frame.gas < CODE_DEPOSIT_GAS * len as u64 {
                    Some(Halt::OutOfGas)
                } else {
                    None
                };
                if let Some(h) = halt {
                    self.journal.revert(cp);
                    return Ok(CallOutcome::halt(h));
                }
                frame.gas -= CODE_DEPOSIT_GAS * len as u64;
                self.journal.set_code(&address, output.clone());
                Ok(CallOutcome {
                    kind: ExitKind::Success,
                    gas_left: frame.gas,
                    output,
                    created: Some(address),
                })
            }
            ExitKind::Revert => {
                self.journal.revert(cp);
                Ok(CallOutcome { kind, gas_left: frame.gas, output, created: None })
            }
            ExitKind::Halt(_) => {
                self.journal.revert(cp);
                Ok(CallOutcome { kind, gas_left: 0, output: Vec::new(), created: None })
            }
        }
    }

    // ---- interpreter loop --------------------------------------------------------------

    fn run(&mut self, f: &mut Frame) -> Result<(ExitKind, Vec<u8>), Fatal> {
        loop {
            if self.steps.is_multiple_of(STEPS_PER_CLOCK_READ) {
                self.check_time()?;
            }
            self.steps += 1;
            match self.step(f) {
                Ok(Flow::Continue) => {}
                Ok(Flow::Exit(kind, out)) => return Ok((kind, out)),
                Err(Stop::Halt(h)) => return Ok((ExitKind::Halt(h), Vec::new())),
                Err(Stop::Fatal(e)) => return Err(e),
            }
        }
    }

    fn account_access(&mut self, f: &mut Frame, addr: &Address) -> Result<(), Halt> {
        let cold = self.journal.warm_address(addr);
        f.charge(if cold { COLD_ACCOUNT_ACCESS } else { WARM_ACCESS })
    }

    #[allow(clippy::too_many_lines)]
    fn step(&mut self, f: &mut Frame) -> Result<Flow, Stop> {
        if f.pc >= f.code.len() {
            return Ok(Flow::Exit(ExitKind::Success, Vec::new()));
        }
        let code = Rc::clone(&f.code);
        let op = code[f.pc];
        f.pc += 1;
        let spec_cancun = self.cancun();
        if f.gas < u64::from(FIRST_GAS[op as usize]) {
            return Err(Halt::OutOfGas.into());
        }
        match op {
            0x00 => return Ok(Flow::Exit(ExitKind::Success, Vec::new())),
            // ---- arithmetic ----
            0x01 => bin(f, 3, |a, b| a.wrapping_add(b))?,
            0x02 => bin(f, 5, |a, b| a.wrapping_mul(b))?,
            0x03 => bin(f, 3, |a, b| a.wrapping_sub(b))?,
            0x04 => bin(f, 5, |a, b| a.div_rem(b).0)?,
            0x05 => bin(f, 5, |a, b| a.sdiv(b))?,
            0x06 => bin(f, 5, |a, b| a.div_rem(b).1)?,
            0x07 => bin(f, 5, |a, b| a.smod(b))?,
            0x08 => {
                f.charge(8)?;
                let (a, b, n) = (f.pop()?, f.pop()?, f.pop()?);
                f.push(a.add_mod(b, n))?;
            }
            0x09 => {
                f.charge(8)?;
                let (a, b, n) = (f.pop()?, f.pop()?, f.pop()?);
                f.push(a.mul_mod(b, n))?;
            }
            0x0a => {
                let (a, e) = (f.pop()?, f.pop()?);
                f.charge(10 + 50 * e.byte_len() as u64)?;
                f.push(a.pow(e))?;
            }
            0x0b => bin(f, 5, |b, x| x.sign_extend(b))?,
            // ---- comparison / bitwise ----
            0x10 => bin(f, 3, |a, b| bool_word(a < b))?,
            0x11 => bin(f, 3, |a, b| bool_word(a > b))?,
            0x12 => bin(f, 3, |a, b| bool_word(a.slt(b)))?,
            0x13 => bin(f, 3, |a, b| bool_word(b.slt(a)))?,
            0x14 => bin(f, 3, |a, b| bool_word(a == b))?,
            0x15 => {
                f.charge(3)?;
                let a = f.pop()?;
                f.push(bool_word(a.is_zero()))?;
            }
            0x16 => bin(f, 3, |a, b| a & b)?,
            0x17 => bin(f, 3, |a, b| a | b)?,
            0x18 => bin(f, 3, |a, b| a ^ b)?,
            0x19 => {
                f.charge(3)?;
                let a = f.pop()?;
                f.push(!a)?;
            }
            0x1a => bin(f, 3, |i, x| x.byte(i))?,
            0x1b => bin(f, 3, |s, v| shift(s, |n| v.shl(n), U256::ZERO))?,
            0x1c => bin(f, 3, |s, v| shift(s, |n| v.shr(n), U256::ZERO))?,
            0x1d => bin(f, 3, |s, v| {
                shift(s, |n| v.sar(n), if v.is_negative() { U256::MAX } else { U256::ZERO })
            })?,
            // CLZ (`0x2998790`), an unknown opcode before Osaka.
            0x1e if self.ctx.block.spec >= HyperEvmSpecId::Osaka => {
                f.charge(5)?;
                let a = f.pop()?;
                f.push(U256::from_u64(256 - a.bits() as u64))?;
            }
            // ---- keccak ----
            0x20 => {
                let (off, len) = (f.pop()?, f.pop()?);
                f.charge(30)?;
                let (o, l) = f.priced_range(off, len, 6)?;
                let h = keccak256(&f.memory[o..o + l]);
                f.push(U256::from_be_bytes(h))?;
            }
            // ---- environment ----
            0x30 => {
                f.charge(2)?;
                f.push(U256::from_address(&f.address))?;
            }
            0x31 => {
                let a = f.pop()?.to_address();
                self.account_access(f, &a)?;
                let b = self.journal.balance(&a);
                f.push(b)?;
            }
            0x32 => {
                f.charge(2)?;
                f.push(U256::from_address(&self.ctx.origin))?;
            }
            0x33 => {
                f.charge(2)?;
                f.push(U256::from_address(&f.caller))?;
            }
            0x34 => {
                f.charge(2)?;
                f.push(f.value)?;
            }
            0x35 => {
                f.charge(3)?;
                let i = f.pop()?;
                let mut w = [0u8; 32];
                if let Some(i) = i.to_u64() {
                    let i = i as usize;
                    if i < f.input.len() {
                        let n = (f.input.len() - i).min(32);
                        w[..n].copy_from_slice(&f.input[i..i + n]);
                    }
                }
                f.push(U256::from_be_bytes(w))?;
            }
            0x36 => {
                f.charge(2)?;
                f.push(U256::from_u64(f.input.len() as u64))?;
            }
            0x37 => {
                let (dst, src, len) = (f.pop()?, f.pop()?, f.pop()?);
                f.charge(3)?;
                let (d, l) = f.priced_range(dst, len, 3)?;
                let input = Rc::clone(&f.input);
                copy_padded(&mut f.memory, d, l, &input, src);
            }
            0x38 => {
                f.charge(2)?;
                f.push(U256::from_u64(f.code.len() as u64))?;
            }
            0x39 => {
                let (dst, src, len) = (f.pop()?, f.pop()?, f.pop()?);
                f.charge(3)?;
                let (d, l) = f.priced_range(dst, len, 3)?;
                copy_padded(&mut f.memory, d, l, &code, src);
            }
            0x3a => {
                f.charge(2)?;
                f.push(self.ctx.gas_price)?;
            }
            0x3b => {
                let a = f.pop()?.to_address();
                self.account_access(f, &a)?;
                let n = self.journal.code(&a).len();
                f.push(U256::from_u64(n as u64))?;
            }
            0x3c => {
                let (addr, dst, src, len) = (f.pop()?, f.pop()?, f.pop()?, f.pop()?);
                let a = addr.to_address();
                self.account_access(f, &a)?;
                let (d, l) = f.priced_range(dst, len, 3)?;
                let c = self.journal.code(&a);
                copy_padded(&mut f.memory, d, l, &c, src);
            }
            0x3d => {
                f.charge(2)?;
                f.push(U256::from_u64(f.return_data.len() as u64))?;
            }
            0x3e => {
                let (dst, src, len) = (f.pop()?, f.pop()?, f.pop()?);
                f.charge(3)?;
                let l = operand(len)? as u64;
                let end = src.to_u64().and_then(|s| s.checked_add(l)).ok_or(Halt::OutOfOffset)?;
                if end > f.return_data.len() as u64 {
                    return Err(Halt::OutOfOffset.into());
                }
                let (d, l) = f.priced_range(dst, len, 3)?;
                if l > 0 {
                    let s = src.to_u64().expect("checked above") as usize;
                    f.memory[d..d + l].copy_from_slice(&f.return_data[s..s + l]);
                }
            }
            0x3f => {
                let a = f.pop()?.to_address();
                self.account_access(f, &a)?;
                let w = if self.journal.is_empty(&a) {
                    U256::ZERO
                } else {
                    U256::from_be_bytes(self.journal.code_hash(&a))
                };
                f.push(w)?;
            }
            0x40 => {
                f.charge(20)?;
                let n = f.pop()?;
                let cur = self.ctx.block.number;
                let h = match n.to_u64() {
                    Some(n) if n < cur && cur - n <= 256 => self.journal.db().block_hash(n),
                    _ => [0u8; 32],
                };
                f.push(U256::from_be_bytes(h))?;
            }
            0x41 => {
                f.charge(2)?;
                f.push(U256::from_address(&self.ctx.block.coinbase))?;
            }
            0x42 => {
                f.charge(2)?;
                f.push(U256::from_u64(self.ctx.block.timestamp))?;
            }
            0x43 => {
                f.charge(2)?;
                f.push(U256::from_u64(self.ctx.block.number))?;
            }
            0x44 => {
                f.charge(2)?;
                f.push(U256::from_be_bytes(self.ctx.block.prevrandao))?;
            }
            0x45 => {
                f.charge(2)?;
                f.push(U256::from_u64(self.ctx.block.gas_limit))?;
            }
            0x46 => {
                f.charge(2)?;
                f.push(U256::from_u64(self.ctx.block.chain_id))?;
            }
            0x47 => {
                f.charge(5)?;
                let b = self.journal.balance(&f.address);
                f.push(b)?;
            }
            0x48 => {
                f.charge(2)?;
                f.push(self.ctx.block.base_fee)?;
            }
            0x49 if spec_cancun => {
                f.charge(3)?;
                let index = f.pop()?.to_u64().and_then(|index| usize::try_from(index).ok());
                let hash = index.and_then(|index| self.ctx.blob_hashes.get(index));
                f.push(hash.map_or(U256::ZERO, |hash| U256::from_be_bytes(*hash)))?;
            }
            0x4a if spec_cancun => {
                f.charge(2)?;
                f.push(self.ctx.block.blob_base_fee)?;
            }
            // ---- stack / memory / storage / flow ----
            0x50 => {
                f.charge(2)?;
                f.pop()?;
            }
            0x51 => {
                f.charge(3)?;
                let off = f.pop()?;
                let (o, _) = f.range(off, U256::from_u64(32))?;
                f.push(U256::from_be_slice(&f.memory[o..o + 32]))?;
            }
            0x52 => {
                f.charge(3)?;
                let (off, v) = (f.pop()?, f.pop()?);
                let (o, _) = f.range(off, U256::from_u64(32))?;
                f.memory[o..o + 32].copy_from_slice(&v.to_be_bytes());
            }
            0x53 => {
                f.charge(3)?;
                let (off, v) = (f.pop()?, f.pop()?);
                let (o, _) = f.range(off, U256::ONE)?;
                f.memory[o] = v.0[0] as u8;
            }
            0x54 => {
                let key = f.pop()?;
                let cold = self.journal.warm_slot(&f.address, &key);
                f.charge(if cold { COLD_SLOAD } else { WARM_ACCESS })?;
                let v = self.journal.sload(&f.address, &key);
                f.push(v)?;
            }
            0x55 => {
                if f.is_static {
                    return Err(Halt::WriteProtection.into());
                }
                let (key, new) = (f.pop()?, f.pop()?);
                if f.gas <= CALL_STIPEND {
                    f.gas = 0;
                    return Err(Halt::OutOfGas.into());
                }
                let o = self.journal.sstore(&f.address, &key, new);
                let mut cost = if o.was_cold { COLD_SLOAD } else { 0 };
                cost += if o.present == o.new {
                    WARM_ACCESS
                } else if o.original == o.present {
                    if o.original.is_zero() {
                        20_000
                    } else {
                        2_900
                    }
                } else {
                    WARM_ACCESS
                };
                f.charge(cost)?;
                if o.present != o.new {
                    let mut refund = 0i64;
                    if o.original == o.present {
                        if !o.original.is_zero() && o.new.is_zero() {
                            refund += 4_800;
                        }
                    } else {
                        if !o.original.is_zero() {
                            if o.present.is_zero() {
                                refund -= 4_800;
                            } else if o.new.is_zero() {
                                refund += 4_800;
                            }
                        }
                        if o.original == o.new {
                            refund += if o.original.is_zero() { 20_000 - 100 } else { 2_900 - 100 };
                        }
                    }
                    if refund != 0 {
                        self.journal.add_refund(refund);
                    }
                }
            }
            0x56 => {
                f.charge(8)?;
                let d = f.pop()?;
                jump(f, d)?;
            }
            0x57 => {
                f.charge(10)?;
                let (d, c) = (f.pop()?, f.pop()?);
                if !c.is_zero() {
                    jump(f, d)?;
                }
            }
            0x58 => {
                f.charge(2)?;
                f.push(U256::from_u64((f.pc - 1) as u64))?;
            }
            0x59 => {
                f.charge(2)?;
                f.push(U256::from_u64(f.memory.len() as u64))?;
            }
            0x5a => {
                f.charge(2)?;
                f.push(U256::from_u64(f.gas))?;
            }
            0x5b => f.charge(1)?,
            0x5c if spec_cancun => {
                f.charge(100)?;
                let key = f.pop()?;
                f.push(self.journal.tload(&f.address, &key))?;
            }
            0x5d if spec_cancun => {
                if f.is_static {
                    return Err(Halt::WriteProtection.into());
                }
                f.charge(100)?;
                let (key, v) = (f.pop()?, f.pop()?);
                self.journal.tstore(&f.address, &key, v);
            }
            0x5e if spec_cancun => {
                let (dst, src, len) = (f.pop()?, f.pop()?, f.pop()?);
                f.charge(3)?;
                let l = f.priced_length(len, 3)?;
                if l > 0 {
                    let (s, d) = (operand(src)?, operand(dst)?);
                    f.grow(s.max(d), l)?;
                    f.memory.copy_within(s..s + l, d);
                }
            }
            0x5f if spec_cancun => {
                f.charge(2)?;
                f.push(U256::ZERO)?;
            }
            0x60..=0x7f => {
                f.charge(3)?;
                let n = (op - 0x5f) as usize;
                let start = f.pc;
                let mut w = [0u8; 32];
                for i in 0..n {
                    if let Some(b) = code.get(start + i) {
                        w[32 - n + i] = *b;
                    }
                }
                f.pc += n;
                f.push(U256::from_be_bytes(w))?;
            }
            0x80..=0x8f => {
                f.charge(3)?;
                let n = (op - 0x7f) as usize;
                // #115 reports a missing operand as an overflow here.
                f.need(n).map_err(|_| Halt::StackOverflow)?;
                let v = f.stack[f.stack.len() - n];
                f.push(v)?;
            }
            0x90..=0x9f => {
                f.charge(3)?;
                let n = (op - 0x8f) as usize;
                f.need(n + 1)?;
                let top = f.stack.len() - 1;
                f.stack.swap(top, top - n);
            }
            0xa0..=0xa4 => {
                if f.is_static {
                    return Err(Halt::WriteProtection.into());
                }
                let n = (op - 0xa0) as usize;
                let (off, len) = (f.pop()?, f.pop()?);
                let mut topics = Vec::with_capacity(n);
                for _ in 0..n {
                    topics.push(f.pop()?.to_be_bytes());
                }
                f.charge(375)?;
                let bytes = operand(len)? as u64;
                f.charge((375 * n as u64).saturating_add(bytes.saturating_mul(8)))?;
                let (o, l) = f.range(off, len)?;
                self.journal.log(Log {
                    address: f.address,
                    topics,
                    data: f.memory[o..o + l].to_vec(),
                });
            }
            0xf0 | 0xf5 => {
                if f.is_static {
                    return Err(Halt::WriteProtection.into());
                }
                let value = f.pop()?;
                let (off, len) = (f.pop()?, f.pop()?);
                let salt = if op == 0xf5 { Some(f.pop()?) } else { None };
                if spec_cancun && operand(len)? > MAX_INITCODE_SIZE {
                    return Err(Halt::CreateInitCodeSizeLimit.into());
                }
                let (o, l) = f.priced_range(off, len, if spec_cancun { 2 } else { 0 })?;
                f.charge(32_000)?;
                if salt.is_some() {
                    f.charge(6 * words(l))?;
                }
                let init_code = f.memory[o..o + l].to_vec();
                let gas = f.gas - f.gas / 64;
                f.gas -= gas;
                let outcome = self.create(CreateInputs {
                    caller: f.address,
                    value,
                    init_code,
                    gas,
                    scheme: match salt {
                        Some(salt) => CreateScheme::Create2 { salt },
                        None => CreateScheme::Create,
                    },
                    depth: f.depth + 1,
                })?;
                f.gas += outcome.gas_left;
                f.return_data = if outcome.kind == ExitKind::Revert {
                    outcome.output.clone()
                } else {
                    Vec::new()
                };
                match outcome.created {
                    Some(a) if outcome.is_success() => f.push(U256::from_address(&a))?,
                    _ => f.push(U256::ZERO)?,
                }
            }
            0xf1 | 0xf2 | 0xf4 | 0xfa => self.op_call(f, op)?,
            0xf3 | 0xfd => {
                let (off, len) = (f.pop()?, f.pop()?);
                let (o, l) = f.range(off, len)?;
                let out = f.memory[o..o + l].to_vec();
                let kind = if op == 0xf3 { ExitKind::Success } else { ExitKind::Revert };
                return Ok(Flow::Exit(kind, out));
            }
            0xff => {
                if f.is_static {
                    return Err(Halt::WriteProtection.into());
                }
                let ben = f.pop()?.to_address();
                f.charge(5_000)?;
                if self.journal.warm_address(&ben) {
                    f.charge(COLD_ACCOUNT_ACCESS)?;
                }
                let has_value = !self.journal.balance(&f.address).is_zero();
                if has_value && self.journal.is_empty(&ben) {
                    f.charge(25_000)?;
                }
                self.journal.selfdestruct_with_eip6780(&f.address, &ben, spec_cancun);
                return Ok(Flow::Exit(ExitKind::Success, Vec::new()));
            }
            other => return Err(Halt::InvalidOpcode(other).into()),
        }
        Ok(Flow::Continue)
    }

    fn op_call(&mut self, f: &mut Frame, op: u8) -> Result<(), Stop> {
        f.charge(WARM_ACCESS)?;
        let gas_req = f.pop()?;
        let to = f.pop()?.to_address();
        let value = if op == 0xf1 || op == 0xf2 { f.pop()? } else { U256::ZERO };
        let (a_off, a_len, r_off, r_len) = (f.pop()?, f.pop()?, f.pop()?, f.pop()?);
        let has_value = !value.is_zero();
        if op == 0xf1 && has_value && f.is_static {
            return Err(Halt::WriteProtection.into());
        }
        let (ao, al) = f.range(a_off, a_len)?;
        let (ro, rl) = f.range(r_off, r_len)?;

        let cold = self.journal.warm_address(&to);
        let mut cost = if cold { COLD_ACCOUNT_ACCESS - WARM_ACCESS } else { 0 };
        if has_value && (op == 0xf1 || op == 0xf2) {
            cost += 9_000;
            if op == 0xf1 && self.journal.is_empty(&to) {
                cost += 25_000;
            }
        }
        f.charge(cost)?;
        let cap = f.gas - f.gas / 64;
        let gas = gas_req.to_u64().unwrap_or(u64::MAX).min(cap);
        f.gas -= gas;
        let callee_gas = if has_value && (op == 0xf1 || op == 0xf2) { gas + CALL_STIPEND } else { gas };

        let input = Rc::new(f.memory[ao..ao + al].to_vec());
        let inputs = match op {
            0xf1 => CallInputs {
                kind: CallKind::Call,
                caller: f.address,
                target: to,
                code_address: to,
                value,
                transfers_value: true,
                input,
                gas: callee_gas,
                is_static: f.is_static,
                depth: f.depth + 1,
            },
            0xf2 => CallInputs {
                kind: CallKind::CallCode,
                caller: f.address,
                target: f.address,
                code_address: to,
                value,
                transfers_value: true,
                input,
                gas: callee_gas,
                is_static: f.is_static,
                depth: f.depth + 1,
            },
            0xf4 => CallInputs {
                kind: CallKind::DelegateCall,
                caller: f.caller,
                target: f.address,
                code_address: to,
                value: f.value,
                transfers_value: false,
                input,
                gas: callee_gas,
                is_static: f.is_static,
                depth: f.depth + 1,
            },
            _ => CallInputs {
                kind: CallKind::StaticCall,
                caller: f.address,
                target: to,
                code_address: to,
                value: U256::ZERO,
                transfers_value: true,
                input,
                gas: callee_gas,
                is_static: true,
                depth: f.depth + 1,
            },
        };
        let outcome = self.call(inputs)?;
        f.gas += outcome.gas_left;
        let n = rl.min(outcome.output.len());
        if n > 0 {
            f.memory[ro..ro + n].copy_from_slice(&outcome.output[..n]);
        }
        let ok = outcome.is_success();
        f.return_data = outcome.output;
        f.push(bool_word(ok))?;
        Ok(())
    }
}

fn bool_word(b: bool) -> U256 {
    if b {
        U256::ONE
    } else {
        U256::ZERO
    }
}

fn bin(f: &mut Frame, gas: u64, op: impl FnOnce(U256, U256) -> U256) -> Result<(), Halt> {
    f.charge(gas)?;
    let (a, b) = (f.pop()?, f.pop()?);
    f.push(op(a, b))
}

/// `SHL`/`SHR`/`SAR` with an out-of-range (`>= 256` or wider than `u64`) shift amount.
fn shift(amount: U256, apply: impl FnOnce(usize) -> U256, overflow: U256) -> U256 {
    match amount.to_u64() {
        Some(n) if n < 256 => apply(n as usize),
        _ => overflow,
    }
}

fn jump(f: &mut Frame, dest: U256) -> Result<(), Halt> {
    let d = dest.to_u64().ok_or(Halt::InvalidJump)? as usize;
    if d < f.jumpdests.len() && f.jumpdests[d] {
        f.pc = d;
        Ok(())
    } else {
        Err(Halt::InvalidJump)
    }
}

/// Copy `len` bytes of `src[src_off..]` into `mem[dst..]`, zero-filling past the end.
fn copy_padded(mem: &mut [u8], dst: usize, len: usize, src: &[u8], src_off: U256) {
    if len == 0 {
        return;
    }
    let slot = &mut mem[dst..dst + len];
    slot.fill(0);
    if let Some(s) = src_off.to_u64() {
        let s = s as usize;
        if s < src.len() {
            let n = (src.len() - s).min(len);
            slot[..n].copy_from_slice(&src[s..s + n]);
        }
    }
}
