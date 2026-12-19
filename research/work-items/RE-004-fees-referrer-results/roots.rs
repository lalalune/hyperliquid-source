type R<T> = Result<T, rmp_serde::decode::Error>;
type J<T> = Result<T, serde_json::Error>;
pub type Users = L1Map<User, Referrer>;
pub type Pair = (User, Referrer);

#[no_mangle]
pub static ROW: unsafe fn(*mut J<Referrer>) = std::ptr::drop_in_place::<J<Referrer>>;
#[no_mangle]
pub static PAIR: unsafe fn(*mut J<Pair>) = std::ptr::drop_in_place::<J<Pair>>;
#[no_mangle]
pub static WIRE: unsafe fn(*mut R<Pair>) = std::ptr::drop_in_place::<R<Pair>>;
#[no_mangle]
pub static USERS: unsafe fn(*mut R<Users>) = std::ptr::drop_in_place::<R<Users>>;
#[cfg(keep_io)]
#[no_mangle]
pub static IO: unsafe fn(*mut std::io::Error) = std::ptr::drop_in_place::<std::io::Error>;

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    fn row(n: usize) -> Referrer {
        let rows = (0..n).map(|i| ([i as u8; 20], chrono::NaiveDateTime::MIN));
        let users = if n <= 64 {
            Store::Small(rows.collect())
        } else {
            Store::Large(rows.collect())
        };
        Referrer {
            code: "referral".into(),
            users: L1Map(users),
            left: 0,
            period: 0,
            quota: 0,
        }
    }

    #[test]
    fn layouts_and_success() {
        assert_eq!(size_of::<Referrer>(), 80);
        assert_eq!(offset_of!(Referrer, code), 0);
        assert_eq!(offset_of!(Referrer, users), 24);
        assert_eq!(offset_of!(Pair, 1), 24);
        for n in [0, 1, 64, 65, 200] {
            drop(J::Ok(row(n)));
            drop(R::Ok(([1u8; 20], row(n))));
        }
    }

    #[test]
    fn failures() {
        for bytes in [&b""[..], &[0xc1], &[0xd9, 8, 97]] {
            let err = rmp_serde::from_slice::<String>(bytes).unwrap_err();
            drop(R::<Pair>::Err(err));
        }
        let err = serde_json::from_str::<String>("[").unwrap_err();
        drop(J::<Referrer>::Err(err));
        let err = std::io::Error::other("read failed");
        drop(J::<Referrer>::Err(serde_json::Error::io(err)));
    }
}
