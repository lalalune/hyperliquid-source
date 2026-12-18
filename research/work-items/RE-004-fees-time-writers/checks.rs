// SPDX-License-Identifier: MIT
#[test]
fn referred_user_time() {
    use crate::vip::{Time, Timed};
    for (sec, ns, expected) in [
        (0, 0, ""),
        (0, 1, "1970-01-01T00:00:00.000000001"),
        (1, 0, "1970-01-01T00:00:01"),
        (-1, 0, "1969-12-31T23:59:59"),
        (86400, 0, "1970-01-02T00:00:00"),
    ] {
        let value = Timed {
            t: Time(
                chrono::DateTime::from_timestamp(sec, ns)
                    .unwrap()
                    .naive_utc(),
            ),
        };
        let mut named = vec![0x80];
        let mut compact = vec![0x90];
        if !expected.is_empty() {
            named = vec![0x81, 0xa1, b't'];
            compact = vec![0x91];
            for buf in [&mut named, &mut compact] {
                buf.push(0xa0 + expected.len() as u8);
                buf.extend_from_slice(expected.as_bytes());
            }
        }
        assert_eq!(ser_rmp_owned(&value), named);
        let mut out = rmp_serde::Serializer::new(Vec::new());
        serde::Serialize::serialize(&value, &mut out).unwrap();
        assert_eq!(out.into_inner(), compact);
        assert_eq!(rmp_serde::to_vec_named(&value).unwrap(), named);
        assert_eq!(rmp_serde::to_vec(&value).unwrap(), compact);
    }
}
