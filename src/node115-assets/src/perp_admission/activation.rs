//! Partial owner layouts for the two upper-address activation checks.
//! The opaque spans are unread. This is not a complete owner or a wire format.
use core::mem::MaybeUninit;

type Key = (i32, u32, u32);
type Opaque<const N: usize> = [MaybeUninit<u8>; N];

#[repr(C)]
pub struct ActivationView<const GAP: usize> {
    prefix: Opaque<16>,
    pub base: u64,
    before_counter: Opaque<16>,
    pub counter: u64,
    before_current: Opaque<48>,
    pub current: Key,
    owner_fields: Opaque<GAP>,
    pub minimum: u64,
    before_required: Opaque<100>,
    pub required: Key,
}

// The pre-existing RE-001 mixed-tuple contract gives two different spans
// between the end of the current key and the minimum counter.
pub type CompactActivation = ActivationView<{ 0x4228 - 0x6c }>;
pub type ExtendedActivation = ActivationView<{ 0x4d98 - 0x6c }>;

impl<const GAP: usize> ActivationView<GAP> {
    pub fn new(current: Key, required: Key, counter: u64, minimum: u64, base: u64) -> Self {
        Self {
            prefix: [MaybeUninit::uninit(); 16],
            base,
            before_counter: [MaybeUninit::uninit(); 16],
            counter,
            before_current: [MaybeUninit::uninit(); 48],
            current,
            owner_fields: [MaybeUninit::uninit(); GAP],
            minimum,
            before_required: [MaybeUninit::uninit(); 100],
            required,
        }
    }

    /// The two failed checks lead to the same counter comparison.
    #[inline]
    pub fn status(&self) -> u8 {
        let current = self.current;
        let counter = self.counter;
        if current < self.required {
            return before_activation(counter, self.base);
        }
        if counter >= self.minimum {
            2
        } else {
            before_activation(counter, self.base)
        }
    }
}

#[inline]
fn before_activation(counter: u64, base: u64) -> u8 {
    // Both leaves keep a carry check ahead of the saturating fallback.
    let (sum, carry) = base.overflowing_add(5000);
    let threshold = if carry {
        base.saturating_add(5000)
    } else {
        sum
    };
    u8::from(counter >= threshold)
}
