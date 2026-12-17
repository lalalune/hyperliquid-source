#![forbid(unsafe_code)]
#![allow(dead_code)]

/// 0x70-byte error enum: 0x156 = unknown perp dex index (built eagerly by ok_or and dropped on success).
#[derive(Debug)]
#[repr(u16)]
enum L1Err {
    Pad([u128; 6]) = 0,
    Small(u16, u32) = 1,
    UnknownPdi = 0x156,
    S1(String) = 2,
    S2(String, String) = 3,
    B1(Box<dyn core::any::Any>) = 0x3d,
    V1(Vec<String>) = 0x40,
    B2(Box<dyn core::any::Any>) = 0xf0,
    S3(String) = 0x100,
    Last = 0x1a1,
}

#[repr(C)]
pub struct Clearinghouse {
    _p0: [u8; 0x58],
    pub field_58: u64,
    _p1: [u8; 0x510 - 0x60],
}

#[repr(C)]
pub struct Exchange {
    _pad: [u8; 0x1330],
    pub chs: Vec<Clearinghouse>,
}

impl Exchange {
    #[cfg(not(test))]
    #[inline(never)]
    pub fn inner_2a88650(&mut self, arg: &[u8; 20], xo: E, pdi: usize) -> u64 {
        std::hint::black_box((self as *mut Self, arg, xo, pdi));
        std::hint::black_box(0)
    }
}

include!("clearinghouses.rs");

/// Two 64-bit words passed in rdx/rcx: (clearinghouse field +0x58, 1 when that field is zero).
/// The source-level type is unknown; only the register-pair ABI is pinned.
pub struct E(u64, u64);

fn main() {
    std::hint::black_box(
        Exchange::dexreg_pdi_dispatch as fn(&mut Exchange, &[u8; 20], usize) -> u64,
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    impl Exchange {
        pub(super) fn inner_2a88650(&mut self, arg: &[u8; 20], pair: E, pdi: usize) -> u64 {
            assert_eq!(arg, &[3; 20]);
            assert_eq!(pdi, 1);
            let value = self.chs[1].field_58;
            assert_eq!((pair.0, pair.1), (value, u64::from(value == 0)));
            42
        }
    }

    fn exchange() -> Exchange {
        Exchange {
            _pad: [0; 0x1330],
            chs: Vec::new(),
        }
    }

    #[test]
    fn zero_bypasses_lookup_and_positive_index_forwards_pair() {
        let mut st = exchange();
        assert_eq!(st.dexreg_pdi_dispatch(&[3; 20], 0), 0);
        for field_58 in [1, 0] {
            st.chs.push(Clearinghouse {
                _p0: [0; 0x58],
                field_58,
                _p1: [0; 0x510 - 0x60],
            });
        }
        for word in [0, 9, u64::MAX] {
            st.chs[1].field_58 = word;
            assert_eq!(st.dexreg_pdi_dispatch(&[3; 20], 1), 42);
        }
    }

    #[test]
    #[should_panic(expected = "UnknownPdi")]
    fn absent_nonzero_index_unwraps() {
        exchange().dexreg_pdi_dispatch(&[3; 20], 1);
    }
}
