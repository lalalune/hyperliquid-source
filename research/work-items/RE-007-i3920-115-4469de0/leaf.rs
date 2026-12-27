#![forbid(unsafe_code)]

// Offsets relative to the exchange, as in collect_ring_collateral.
// The caller resolves the root to a bounded slice. Never follow an address.
pub fn leaf_collateral(exchange: &[u8], resolved: Option<(u64, &[u8])>) -> Option<Vec<u64>> {
    let word = |at| {
        Some(u64::from_le_bytes(
            exchange.get(at..at + 8)?.try_into().ok()?,
        ))
    };
    if word(0x378)? != 1 << 63 {
        return None;
    }
    let root = word(0x380)?;
    let height = word(0x388)?;
    if root == 0 {
        return Some(Vec::new());
    }
    if height != 0 {
        return None; // internal root outside scope
    }
    let (address, node) = resolved?;
    if address != root {
        return None;
    }
    let n = usize::from(u16::from_le_bytes(node.get(0x62..0x64)?.try_into().ok()?));
    if n > 11 || word(0x390)? != n as u64 {
        return None;
    }
    let keys = node.get(8..8 + n * 8)?.chunks_exact(8);
    let statuses = node.get(0x64..0x64 + n)?;
    Some(
        keys.zip(statuses)
            .filter_map(|(k, &s)| (s == 0).then(|| u64::from_le_bytes(k.try_into().unwrap())))
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    #[test]
    fn fixtures() {
        let mut exchange = [0; 0x398];
        let mut node = [0; 112];
        let mut input = std::io::stdin().lock();
        for _ in 0..4096 {
            input.read_exact(&mut exchange[0x378..]).unwrap();
            input.read_exact(&mut node).unwrap();
            let mut expected = [0; 12];
            input.read_exact(&mut expected).unwrap();
            let actual = leaf_collateral(&exchange, Some((4096, &node))).unwrap();
            assert_eq!(actual.len(), expected[0] as usize);
            for &key in &actual {
                let mut bytes = [0; 8];
                input.read_exact(&mut bytes).unwrap();
                assert_eq!(key, u64::from_le_bytes(bytes));
            }
            for (i, &hit) in expected[1..].iter().enumerate() {
                let key = u64::from_le_bytes(node[8 + i * 8..16 + i * 8].try_into().unwrap());
                assert_eq!(actual.contains(&key), hit != 0);
            }
        }
        assert_eq!(input.read(&mut [0]).unwrap(), 0);
    }

    #[test]
    fn boundaries() {
        let mut e = [0; 0x398];
        let mut n = [0; 112];
        e[0x37f] = 128;
        e[0x388] = 1;
        assert!(leaf_collateral(&e[..0x38f], None).is_none());
        assert_eq!(leaf_collateral(&e[..0x390], None), Some(Vec::new()));
        e[0x388] = 0;
        e[0x380] = 1;
        e[0x390] = 11;
        n[0x62] = 11;
        assert!(leaf_collateral(&e, Some((2, &n))).is_none());
        assert!(leaf_collateral(&e, Some((1, &n[..110]))).is_none());
        assert!(leaf_collateral(&e[..0x397], Some((1, &n))).is_none());
        e[0x388] = 1;
        assert!(leaf_collateral(&e, Some((1, &n))).is_none());
        e[0x388] = 0;
        e[0x390] = 12;
        assert!(leaf_collateral(&e, Some((1, &n))).is_none());
        n[0x62] = 12;
        assert!(leaf_collateral(&e, Some((1, &n))).is_none());
        e[0x37f] = 0;
        e[0x380] = 0;
        assert!(leaf_collateral(&e, None).is_none());
    }
}
