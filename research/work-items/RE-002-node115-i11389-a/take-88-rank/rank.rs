#[derive(Copy, Clone)]
pub struct Rank(f64);
impl Rank {
    fn bits(self) -> u64 {
        let v = self.0.to_bits();
        if v >> 63 == 0 {
            v | (1 << 63)
        } else {
            !v
        }
    }
}
impl Eq for Rank {}
impl PartialEq for Rank {
    fn eq(&self, b: &Self) -> bool {
        self.bits() == b.bits()
    }
}
impl Ord for Rank {
    fn cmp(&self, b: &Self) -> std::cmp::Ordering {
        self.bits().cmp(&b.bits())
    }
}
impl PartialOrd for Rank {
    fn partial_cmp(&self, b: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(b))
    }
}
#[repr(C)]
pub struct Row(Head, u64, f64, [u64; 5]);
#[no_mangle]
pub fn select(mut a: Vec<Row>, n: usize) -> Vec<Row> {
    a.sort_by_key(|x| std::cmp::Reverse(Rank(x.2)));
    a.into_iter().take(n).collect()
}
#[cfg(test)]
#[test]
fn prefixes() {
    assert_eq!(std::mem::size_of::<Row>(), 88);
    assert_eq!(std::mem::offset_of!(Row, 2), 40);
    let values = [
        0,
        1 << 63,
        0xfff8000000000001,
        0x7ff8000000000002,
        0x7ff8000000000001,
        0xfff0000000000000,
        0x7ff0000000000000,
        0x7ff0000000000001,
        1,
        (1 << 63) + 1,
        0xfff8000000000002,
    ];
    for len in 0..=64 {
        let input: Vec<_> = (0..len)
            .map(|i| (i as u64, values[i % values.len()]))
            .collect();
        let mut want = input.clone();
        want.sort_unstable_by(|a, b| {
            f64::from_bits(b.1)
                .total_cmp(&f64::from_bits(a.1))
                .then(a.0.cmp(&b.0))
        });
        for limit in 0..=len + 1 {
            let rows = input
                .iter()
                .map(|&(i, v)| {
                    let head = if i % 2 == 0 {
                        Ok(VecDeque::from([[i; 4]]))
                    } else {
                        Err(BTreeMap::from([(i, [i; 3])]))
                    };
                    Row(head, i, f64::from_bits(v), [i; 5])
                })
                .collect();
            let got: Vec<_> = select(rows, limit)
                .into_iter()
                .map(|r| {
                    assert_eq!(r.3, [r.1; 5]);
                    (r.1, r.2.to_bits())
                })
                .collect();
            assert_eq!(got, want[..len.min(limit)]);
        }
    }
}
