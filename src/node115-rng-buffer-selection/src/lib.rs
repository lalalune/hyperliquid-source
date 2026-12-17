//! Recovered buffered-u32/u64 draw/reseed scheduling, not an RNG implementation.
//!
//! Node #115 evidence: RE-012-rng-buffer-selection-115. The API only runs the
//! established policy state. Entropy acquisition and the block refill remain
//! explicit caller-owned boundaries; no entropy source or fake refill exists.
#![no_std]

/// Logical fields only; this is not a `repr(C)` native layout claim.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct State {
    pub cursor: u64,
    pub remaining: i64,
    pub base_budget: i64,
    pub observed_epoch: u64,
    pub key_state: [u8; 48],
    pub buffer: [u32; 64],
}

impl State {
    /// Base and initial remaining budget of a fresh thread_rng state
    /// (`0x5bb952c`, `0x5bb9537`).
    pub const THREAD_RNG_BUDGET: i64 = 0x1_0000;

    /// The state the init closure of the node #115 thread_rng initializer
    /// `0x5bb9340` stores in a new box (`0x5bb9485..0x5bb954d`): cursor 64 over
    /// a zeroed buffer, the 32 provider bytes and 16 zero bytes as key state on
    /// both CPU arms, base and remaining budget `0x10000`, observed epoch 0
    /// (RE-001-node115-thread-rng-init-emulation). `seed` must come from a real
    /// entropy provider; the native panic when it fails stays outside this API.
    pub fn thread_rng(seed: [u8; 32]) -> Self {
        let mut key_state = [0; 48];
        key_state[..32].copy_from_slice(&seed);
        Self {
            cursor: 64,
            remaining: Self::THREAD_RNG_BUDGET,
            base_budget: Self::THREAD_RNG_BUDGET,
            observed_epoch: 0,
            key_state,
            buffer: [0; 64],
        }
    }
}

pub enum Step<'a> {
    Word(u32),
    Entropy(EntropyRequest<'a>),
    Refill(RefillRequest<'a>),
}

pub struct EntropyRequest<'a> {
    state: &'a mut State,
    epoch: u64,
}

pub struct RefillRequest<'a> {
    state: &'a mut State,
}

/// `Unavailable` is the normal-return boundary after native error-box cleanup.
/// Allocation failure, panic and unwind behavior of that cleanup are excluded.
pub enum EntropyOutcome {
    Seed([u8; 32]),
    Unavailable,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BudgetOverflow;

/// A result the caller obtained from a real, separate block-refill provider.
/// The policy does not generate or validate the cryptography of these bytes.
pub struct RefillOutput {
    pub key_state: [u8; 48],
    pub words: [u32; 64],
}

/// Consume a buffered word or stop at the actual entropy/refill boundary.
/// The stored buffer must belong to this key/cursor at the captured call boundary.
pub fn begin(state: &mut State, epoch: u64) -> Step<'_> {
    if state.cursor < 64 {
        let word = state.buffer[state.cursor as usize];
        state.cursor += 1;
        return Step::Word(word);
    }
    match select_refill(state, epoch) {
        Ok(request) => Step::Refill(request),
        Err(request) => Step::Entropy(request),
    }
}

/// Draw the little-endian pair consumed by #115 at 0x1562120, before
/// the caller's remainder test. Only request entropy when reseeding.
/// Uses the four-block fallback on every refill, without CPU dispatch.
pub fn draw_u64(
    state: &mut State,
    epoch: u64,
    entropy: impl FnOnce() -> EntropyOutcome,
) -> Result<u64, BudgetOverflow> {
    let cursor = state.cursor;
    if cursor < 63 {
        let i = cursor as usize;
        state.cursor += 2;
        return Ok(pair(state.buffer[i], state.buffer[i + 1]));
    }

    // At 0x1562192 the low half is saved without committing cursor 64.
    // Even if reseeding overflows, the last buffered word is still pending.
    let low = (cursor == 63).then(|| state.buffer[63]);
    let refill = match select_refill(state, epoch) {
        Ok(request) => request,
        Err(request) => request.resume(entropy())?,
    };
    let first = refill.complete_four_block_fallback();
    if let Some(last) = low {
        Ok(pair(last, first))
    } else {
        state.cursor = 2;
        Ok(pair(first, state.buffer[1]))
    }
}

fn pair(low: u32, high: u32) -> u64 {
    u64::from(low) | (u64::from(high) << 32)
}

fn select_refill(state: &mut State, epoch: u64) -> Result<RefillRequest<'_>, EntropyRequest<'_>> {
    // Native `js` observes the subtraction sign bit, not signed-order overflow.
    let difference = state.observed_epoch.wrapping_sub(epoch);
    if state.remaining > 0 && difference & (1_u64 << 63) == 0 {
        state.remaining -= 256;
        Ok(RefillRequest { state })
    } else {
        Err(EntropyRequest { state, epoch })
    }
}

impl<'a> EntropyRequest<'a> {
    pub const BYTES: usize = 32;

    pub fn state(&self) -> &State {
        self.state
    }

    /// Resume after entropy acquisition and any normal error-box cleanup.
    /// Successful seed installation and the epoch write precede the checked
    /// budget subtraction; an overflow preserves those earlier state writes.
    /// A successful seed first stores the base budget as the remaining budget
    /// (`0x5bb9969..0x5bb9971`), so an overflow after success leaves
    /// `remaining == base_budget`; after entropy failure it keeps its old value.
    pub fn resume(self, outcome: EntropyOutcome) -> Result<RefillRequest<'a>, BudgetOverflow> {
        if let EntropyOutcome::Seed(seed) = outcome {
            self.state.remaining = self.state.base_budget;
            self.state.key_state[..32].copy_from_slice(&seed);
            self.state.key_state[32..].fill(0);
        }
        self.state.observed_epoch = self.epoch;
        let next = self
            .state
            .base_budget
            .checked_sub(256)
            .ok_or(BudgetOverflow)?;
        self.state.remaining = next;
        Ok(RefillRequest { state: self.state })
    }
}

impl RefillRequest<'_> {
    /// Six is the native argument, not an asserted algorithm name/round count.
    pub const NATIVE_ARGUMENT: u32 = 6;
    pub const OUTPUT_BYTES: usize = 256;

    pub fn state(&self) -> &State {
        self.state
    }

    /// Resume only after the external block refill returns normally. This call
    /// consumes the request, installs its returned state, then reads word zero.
    /// No success or output is synthesized if the caller does not resume it.
    pub fn complete(self, output: RefillOutput) -> u32 {
        self.state.key_state = output.key_state;
        self.state.buffer = output.words;
        self.state.cursor = 1;
        self.state.buffer[0]
    }

    /// Run the six-double-round four-block refill and resume the buffer. CPU
    /// features are not inferred or selected here. On 24 emulated vectors, all
    /// five node #115 dispatch arms of `0x5bba800` returned these words and this
    /// state, with every arm instruction executed and no data-dependent branch
    /// (RE-001-node115-rng-refill-emulation). That is vector evidence of arm
    /// equivalence, not a proof.
    pub fn complete_four_block_fallback(self) -> u32 {
        let mut core = node115_rng_refill::State {
            key: [0; 8],
            tail: [0; 4],
        };
        for (index, word) in core.key.iter_mut().enumerate() {
            let offset = index * 4;
            *word = u32::from_le_bytes(
                self.state.key_state[offset..offset + 4]
                    .try_into()
                    .expect("fixed key-state word"),
            );
        }
        for (index, word) in core.tail.iter_mut().enumerate() {
            let offset = 32 + index * 4;
            *word = u32::from_le_bytes(
                self.state.key_state[offset..offset + 4]
                    .try_into()
                    .expect("fixed tail-state word"),
            );
        }

        let words = node115_rng_refill::refill(&mut core);
        let mut key_state = [0; 48];
        for (index, word) in core.key.iter().chain(core.tail.iter()).enumerate() {
            key_state[index * 4..index * 4 + 4].copy_from_slice(&word.to_le_bytes());
        }
        self.complete(RefillOutput { key_state, words })
    }
}
