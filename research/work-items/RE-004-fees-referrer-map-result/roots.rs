#[cfg(consumers)]
pub type Iter = std::collections::btree_map::IntoIter<User, Referrer>;
#[cfg(consumers)]
#[no_mangle]
pub static ITER: unsafe fn(*mut Iter) = std::ptr::drop_in_place::<Iter>;

#[cfg(consumers)]
#[inline(never)]
pub fn maprows(m: BTreeMap<User, Referrer>) -> usize {
    m.into_values().map(|r| r.code.len()).sum()
}

#[cfg(consumers)]
#[inline(never)]
pub fn ringrows(m: Rows) -> usize {
    m.into_iter().map(|(_, r)| r.code.len()).sum()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rows(n: usize) -> Rows {
        (0..n)
            .map(|i| {
                let r = Referrer {
                    code: String::from("ref"),
                    users: L1Map(Store::Small(VecDeque::from([(
                        [1; 20],
                        chrono::NaiveDateTime::MIN,
                    )]))),
                    left: 1,
                    period: 2,
                    quota: 3,
                };
                ([i as u8; 20], r)
            })
            .collect()
    }

    #[test]
    fn both_map_representations() {
        assert_eq!(std::mem::size_of::<Pair>(), 104);
        assert_eq!(std::mem::size_of::<Users>(), 32);
        assert_eq!(std::mem::size_of::<R<Users>>(), 40);
        for n in [0, 1, 11, 12, 64, 65, 255] {
            assert_eq!(ringrows(rows(n)), n * 3);
            assert_eq!(maprows(rows(n).into_iter().collect()), n * 3);
            drop(R::Ok(L1Map(Store::Small(rows(n)))));
            drop(R::Ok(L1Map(Store::Large(rows(n).into_iter().collect()))));
            let mut it = rows(n).into_iter().collect::<BTreeMap<_, _>>().into_iter();
            drop(it.next());
            drop(it);
        }
    }

    #[test]
    fn error_cleanup() {
        for bytes in [&b""[..], &[0xc1], &[0xd9, 8, 97]] {
            drop(R::<Users>::Err(
                rmp_serde::from_slice::<String>(bytes).unwrap_err(),
            ));
        }
    }
}
