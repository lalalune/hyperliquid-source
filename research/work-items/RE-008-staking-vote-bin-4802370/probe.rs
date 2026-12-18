//! RE-008 #3928, Vote byte visitor. Record shapes follow RE-008-alt-vote-trackers (MIT).
#[cfg(not(test))]
extern crate tikv_jemallocator;
#[cfg(not(test))]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use failure::Error;
use serde::Deserialize;
#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VoteChoice {
    Yes,
    No,
    Abstain,
}
#[derive(Deserialize)]
pub struct VoteWeight(pub u64);
#[derive(Deserialize)]
pub struct Vote {
    pub choice: VoteChoice,
    pub weight: VoteWeight,
}
type Input<'a> =
    serde::de::value::SeqDeserializer<std::iter::Copied<std::slice::Iter<'a, u8>>, Error>;
#[inline(never)]
fn read_seq(mut s: Input<'_>) -> Result<Vote, Error> {
    use serde::de::SeqAccess;
    let missing =
        |n| <Error as serde::de::Error>::invalid_length(n, &"struct Vote with 2 elements");
    let choice = match s.next_element()? {
        Some(v) => v,
        None => return Err(missing(0)),
    };
    let weight = match s.next_element()? {
        Some(v) => v,
        None => return Err(missing(1)),
    };
    Ok(Vote { choice, weight })
}
#[unsafe(no_mangle)]
pub fn parse(data: &[u8]) -> Result<Vote, Error> {
    read_seq(Input::new(data.iter().copied()))
}

#[unsafe(no_mangle)]
pub static SIZE_ERROR: fn(usize, &dyn serde::de::Expected) -> Error =
    <Error as serde::de::Error>::invalid_length;

#[cfg(test)]
mod tests {
    use super::*;
    use serde::de::{value::U8Deserializer, IntoDeserializer};
    fn check(bytes: &[u8], expected: &str) {
        assert_eq!(parse(bytes).err().unwrap().to_string(), expected);
        let mut bin = vec![0xc4, bytes.len() as u8];
        bin.extend_from_slice(bytes);
        assert_eq!(
            rmp_serde::from_slice::<Vote>(&bin)
                .err()
                .unwrap()
                .to_string(),
            expected
        );
    }
    #[test]
    fn empty_and_truncated() {
        check(
            &[],
            "invalid length 0, expected struct Vote with 2 elements",
        );
        assert!(rmp_serde::from_slice::<Vote>(&[0xc4, 1]).is_err());
    }
    #[test]
    fn each_field_rejects_u8() {
        for byte in 0..=255u8 {
            let expected = format!("invalid type: integer `{byte}`, expected enum VoteChoice");
            check(&[byte], &expected);
            check(&[byte, 0, 255], &expected);
            let d: U8Deserializer<Error> = byte.into_deserializer();
            let error = VoteWeight::deserialize(d).err().unwrap();
            assert_eq!(
                error.to_string(),
                format!("invalid type: integer `{byte}`, expected tuple struct VoteWeight")
            );
        }
    }
}
