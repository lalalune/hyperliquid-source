use base::l1x::L1Map;
type Key = [u8; 20];
type Value = Vec<[u64; 19]>;
type Rows = Vec<(Key, Value)>;
type Index = L1Map<Key, Value>;
#[cfg(not(test))]
unsafe extern "Rust" {
    fn collect_rows(input: &[u64; 3]) -> Rows;
}
#[inline(never)]
pub fn gather(input: [u64; 3]) -> Rows {
    unsafe { collect_rows(&input) }
}
#[unsafe(no_mangle)]
pub fn central(source: &[u64; 3]) -> Index {
    let mut rows = gather(*source);
    Index::sort_rows(&mut rows);
    last_wins(&mut rows);
    Index::from_sorted_unique(rows)
}

#[inline(never)]
// The specialized helper only calls sized free. Model this fact at the caller.
extern "C" fn last_wins(rows: &mut Rows) {
    Index::last_wins(rows)
}

// Synthetic rows exercise the map after the unresolved gather boundary.
#[cfg(test)]
unsafe fn collect_rows(input: &[u64; 3]) -> Rows {
    let [distinct, extra, first] = *input;
    (0..distinct + extra)
        .map(|i| {
            let mut key = [0; 20];
            key[19] = (i % distinct) as u8;
            (key, vec![[first + i; 19]])
        })
        .collect()
}

#[test]
fn storage_boundary_after_dedup() {
    assert_eq!(std::mem::size_of::<(Key, Value)>(), 48);
    assert_eq!(std::mem::size_of::<Index>(), 32);
    for n in [0, 1, 2, 20, 21, 64, 65] {
        let extra = if n > 0 { 1 } else { 0 };
        let mut pairs: Rows = match central(&[n, extra, 100]) {
            Index::Small(ring) => {
                assert!(n <= 64);
                ring.into()
            }
            Index::Large(tree) => {
                assert!(n > 64);
                tree.into_iter().collect()
            }
        };
        assert_eq!(pairs.len(), n as usize);
        for (i, (k, v)) in pairs.drain(..).enumerate() {
            assert_eq!(k[19], i as u8);
            assert_eq!(v[0][0], 100 + if i == 0 { n } else { i as u64 });
        }
    }
}

#[test]
fn repeated_key() {
    let Index::Small(ring) = central(&[1, 65, 9]) else {
        panic!()
    };
    assert_eq!(ring.len(), 1);
    assert_eq!(ring[0].1, vec![[74; 19]]);
}
