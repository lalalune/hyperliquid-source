// RE-001 #3929, node #115. Exercise the integrated helper with the shared cache.
#[allow(dead_code)]
mod hyperliquidity;

#[unsafe(no_mangle)]
pub fn market_cap_in_band(lo: u64, hi: u64, cap: u64) -> bool {
    hyperliquidity::market_cap_in_band_with_force(cap, lo, hi, || {
        cache::cached_arguments();
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inclusive_and_overflow_edges() {
        const L: u64 = 70_000_000;
        const H: u64 = 130_000_000;
        for lo in [
            0,
            1,
            2,
            u64::MAX / L,
            u64::MAX / L + 1,
            u64::MAX / 700_000 + 1,
            u64::MAX,
        ] {
            for hi in [
                0,
                1,
                2,
                u64::MAX / H,
                u64::MAX / H + 1,
                u64::MAX / 1_300_000 + 1,
                u64::MAX,
            ] {
                let a = u128::from(lo) * u128::from(L);
                let b = u128::from(hi) * u128::from(H);
                for edge in [a, b, 0, u128::from(u64::MAX)] {
                    for x in [edge.saturating_sub(1), edge, edge + 1] {
                        if let Ok(cap) = u64::try_from(x) {
                            assert_eq!(
                                market_cap_in_band(lo, hi, cap),
                                a <= x && x <= b && b <= u128::from(u64::MAX)
                            );
                        }
                    }
                }
            }
        }
    }
}
