#[inline(never)]
pub fn load(v: Vec<(User, Referrer)>) -> BTreeMap<User, Referrer> {
    v.into_iter().collect()
}
#[inline(never)]
pub fn load_ring(v: Rows) -> BTreeMap<User, Referrer> {
    v.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make(i: usize) -> (User, Referrer) {
        let key = [(i % 139) as u8; 20];
        let row = (key, chrono::NaiveDateTime::MIN);
        let users = if i % 2 == 0 {
            Store::Small(VecDeque::from([row]))
        } else {
            Store::Large(BTreeMap::from([row]))
        };
        (
            key,
            Referrer {
                code: i.to_string(),
                left: 0,
                users: L1Map(users),
                period: 0,
                quota: i as u64,
            },
        )
    }

    #[test]
    fn last_of_equal_run() {
        for n in [0, 1, 11, 12, 138, 139, 140, 278, 417] {
            let mut rows: Rows = (0..n).map(make).collect();
            if n > 1 {
                rows.rotate_left(1);
            }
            let contiguous = load((0..n).map(make).collect());
            let rotated = load_ring(rows);
            assert_eq!(contiguous.len(), n.min(139));
            assert_eq!(rotated.len(), contiguous.len());
            for (j, (key, entry)) in contiguous.iter().enumerate() {
                assert_eq!(*key, [j as u8; 20]);
                let last = j + (n - 1 - j) / 139 * 139;
                assert_eq!(entry.quota, last as u64);
                assert_eq!(rotated[key].code, if j == 0 { 0 } else { last }.to_string());
            }
        }
    }

    #[test]
    fn row_stride_and_drop_remaining() {
        assert_eq!(std::mem::size_of::<(User, Referrer)>(), 104);
        for count in [0, 1, 16, 32] {
            let mut iter = (0..32).map(make).collect::<Vec<_>>().into_iter();
            for _ in 0..count {
                drop(iter.next().unwrap());
            }
            assert_eq!(iter.len(), 32 - count);
            drop(std::hint::black_box(iter));
        }
    }
}
