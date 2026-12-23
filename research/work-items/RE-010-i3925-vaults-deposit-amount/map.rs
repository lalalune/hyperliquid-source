impl FromIterator<([u8; 20], f64)> for L1Map<[u8; 20], f64> {
    #[inline(never)]
    fn from_iter<I: IntoIterator<Item = ([u8; 20], f64)>>(iter: I) -> Self {
        let mut rows: Vec<([u8; 20], f64)> = iter.into_iter().collect();
        hl_i3925_dep_base::sort_amounts(&mut rows);
        rows.dedup_by(|a, b| {
            if a.0 == b.0 {
                std::mem::swap(a, b);
                true
            } else {
                false
            }
        });
        Self::from_sorted_unique(rows)
    }
}

#[cfg(test)]
#[test]
fn duplicate_cutovers() {
    for n in [0u8, 1, 2, 19, 20, 21, 22, 63, 64, 65, 127] {
        let mut rows = Vec::new();
        for i in (0..n).rev() {
            let mut key = [7; 20];
            key[19] = i;
            rows.push((key, -1.0));
            rows.push((key, -2.0));
            rows.push((key, i as f64));
        }
        let map: L1Map<[u8; 20], f64> = rows.into_iter().collect();
        assert_eq!(matches!(map, L1Map::Large(_)), n > 64);
        let values: Vec<_> = map.into_iter().collect();
        assert_eq!(values.len(), usize::from(n));
        for (i, (key, value)) in values.into_iter().enumerate() {
            assert_eq!((usize::from(key[19]), value), (i, i as f64));
        }
    }
}
