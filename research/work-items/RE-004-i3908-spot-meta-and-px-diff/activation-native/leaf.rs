//! Independent typed views for the two #115 activation layouts. The gaps
//! are opaque. Only the two keys and three counters participate.
#[repr(C)]
pub struct Stamp(pub i32, pub u32, pub u32);
#[repr(C)]
pub struct State<const N: usize> {
    pub prefix: [u64; 2],
    pub base: u64,
    pub reserved: [u64; 2],
    pub counter: u64,
    pub spare: [u64; 6],
    pub current: Stamp,
    pub gap: [u8; N],
    pub minimum: u64,
    pub tail: [u8; 100],
    pub required: Stamp,
}

macro_rules! threshold {
    ($name:ident, $gap:expr) => {
        #[unsafe(no_mangle)]
        pub fn $name(s: &State<$gap>) -> u8 {
            let a = s.current.0;
            let counter = s.counter;
            let first = a < s.required.0;
            'fallback: {
                let earlier = 'compare: {
                    if a != s.required.0 {
                        break 'compare first;
                    }
                    let second = s.current.1 < s.required.1;
                    if s.current.1 != s.required.1 {
                        break 'compare second;
                    }
                    if s.current.2 < s.required.2 {
                        // Code layout hint only. No frequency claim.
                        std::hint::cold_path();
                        break 'fallback;
                    }
                    false
                };
                if !earlier && counter >= s.minimum {
                    return 2;
                }
            }
            // Subtracting the first overflowing base borrows exactly
            // when adding the interval fits. In that case the modular
            // difference is the exact sum.
            let x = s.base;
            let (sum, fits) = x.overflowing_sub(0u64.wrapping_sub(5000));
            let limit = if fits { sum } else { saturated(x) };
            u8::from(counter >= limit)
        }
    };
}
pub fn saturated(x: u64) -> u64 {
    x.saturating_add(5000)
}
threshold!(compact, 0x41bc);
threshold!(extended, 0x4d2c);
