// RE-001. Compile the boundary, without constructing a key or invoking it.
use k256::ecdsa::{Error, SigningKey};
use primitive_types::U256;

#[allow(dead_code)]
#[path = "../../../src/node115-base/src/log_settings.rs"]
mod log_settings;
use log_settings::Signature;

// Only discriminant 3 is constructed here. The target unwrap vtable
// gives the overall storage size and alignment, not the other variants.
#[allow(dead_code)]
#[derive(Debug)]
#[repr(u8)]
enum Failure {
    Bad(Error) = 3,
    Other([u64; 4]) = 0,
}

struct Wide {
    r: U256,
    s: U256,
    v: u64,
}

impl From<Error> for Failure {
    fn from(e: Error) -> Self {
        Self::Bad(e)
    }
}

fn wide(key: &SigningKey, data: [u8; 32]) -> Result<Wide, Failure> {
    let (sig, id) = key.sign_prehash_recoverable(&data)?;
    Ok(Wide {
        r: U256::from_big_endian(&sig.r().to_bytes()),
        s: U256::from_big_endian(&sig.s().to_bytes()),
        v: u64::from(id.to_byte()) + 27,
    })
}

#[inline(never)]
pub fn run(key: &SigningKey, data: [u8; 32]) -> Signature {
    let wide = wide(key, data).unwrap();
    Signature {
        r: wide.r.0,
        s: wide.s.0,
        v: wide.v as u8,
    }
}

fn main() {
    std::hint::black_box(run as fn(&SigningKey, [u8; 32]) -> Signature);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compare_decimal_and_byte_fields() {
        for bit in 0..256 {
            let r = U256::one() << bit;
            let s = !r;
            let v = bit as u8;
            let actual = Signature { r: r.0, s: s.0, v };
            assert_eq!(
                format!("{actual:?}"),
                format!("Signature {{ r: {r:?}, s: {s:?}, v: {v:?} }}")
            );
            assert_eq!(
                format!("{actual:X?}"),
                format!("Signature {{ r: {r:X?}, s: {s:X?}, v: {v:X?} }}")
            );
        }
    }

    #[test]
    fn recovery_range_and_error_layout() {
        for byte in 0..=3 {
            let id = k256::ecdsa::RecoveryId::from_byte(byte).unwrap();
            assert_eq!(
                u64::from(id.to_byte()) + 27,
                [27, 28, 29, 30][usize::from(byte)]
            );
        }
        assert!(k256::ecdsa::RecoveryId::from_byte(4).is_none());
        assert_eq!(size_of::<Failure>(), 40);
        assert_eq!(align_of::<Failure>(), 8);
    }
}
