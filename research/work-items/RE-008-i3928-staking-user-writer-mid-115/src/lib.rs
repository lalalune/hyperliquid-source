#![forbid(unsafe_code)]
use serde::Serialize;
type Writer<'a> = rmp_serde::Serializer<&'a mut Vec<u8>>;
#[derive(Serialize)]
pub struct Time(pub chrono::NaiveDateTime);
#[derive(Serialize)]
pub struct Wei(pub u64);
#[derive(Serialize)]
pub struct UserDelegation {
    #[cfg_attr(feature = "counterexample", serde(rename = "T"))]
    pub t: Time,
    pub w: Wei,
}
fn zero(v: &Wei) -> bool {
    v.0 == 0
}
#[derive(Serialize)]
pub struct UserState {
    #[serde(skip_serializing_if = "zero")]
    pub b: Wei,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "counterexample", serde(rename = "L"))]
    pub l: Option<Time>,
}
pub fn delegation(v: &UserDelegation, s: &mut Writer) -> Result<(), rmp_serde::encode::Error> {
    v.serialize(s)
}
pub fn user(v: &UserState, s: &mut Writer) -> Result<(), rmp_serde::encode::Error> {
    v.serialize(s)
}

#[cfg(all(test, not(feature = "counterexample")))]
mod tests {
    use super::*;
    fn time() -> Time {
        Time(
            chrono::NaiveDate::from_ymd_opt(2024, 2, 29)
                .unwrap()
                .and_hms_opt(1, 2, 3)
                .unwrap(),
        )
    }

    fn check<T: Serialize>(
        value: T,
        write: fn(&T, &mut Writer) -> Result<(), rmp_serde::encode::Error>,
        fields: &[(u8, &[u8])],
    ) {
        let n = fields.len() as u8;
        let mut named = vec![0x80 + n];
        let mut compact = vec![0x90 + n];
        for &(key, bytes) in fields {
            named.extend([0xa1, key]);
            named.extend_from_slice(bytes);
            compact.extend_from_slice(bytes);
        }
        let mut out = Vec::new();
        write(&value, &mut Writer::new(&mut out)).unwrap();
        assert_eq!(out, compact);
        assert_eq!(rmp_serde::to_vec_named(&value).unwrap(), named);
    }

    const DATE: &[u8] = b"\xb32024-02-29T01:02:03";

    #[test]
    fn mandatory_timestamp_and_word() {
        for (amount, bytes) in [
            (0, &[0][..]),
            (u64::MAX, &[0xcf, 255, 255, 255, 255, 255, 255, 255, 255]),
        ] {
            check(
                UserDelegation {
                    t: time(),
                    w: Wei(amount),
                },
                delegation,
                &[(b't', DATE), (b'w', bytes)],
            );
        }
    }

    #[test]
    fn independent_omissions() {
        for amount in [0, 128] {
            for present in [false, true] {
                let mut fields = Vec::new();
                if amount != 0 {
                    fields.push((b'b', &[0xcc, 128][..]));
                }
                if present {
                    fields.push((b'l', DATE));
                }
                check(
                    UserState {
                        b: Wei(amount),
                        l: present.then(time),
                    },
                    user,
                    &fields,
                );
            }
        }
    }
}
