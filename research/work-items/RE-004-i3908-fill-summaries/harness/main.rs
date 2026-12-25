//! Keeps both summaries alive for the comparison build, and tests their arithmetic.
use hl_qa_l1::fills;
use std::hint::black_box;

fn main() {
    black_box(fills::perp as fn(&_, &_) -> _);
    black_box(fills::spot as fn(&_, &_) -> _);
}

#[cfg(test)]
mod tests {
    use hl_qa_l1::aggregate::{Quantity, Row};
    use hl_qa_l1::fills::{perp, spot, Fills, Summary};
    use hl_qa_l1::perp_meta::{AssetInfo, PerpMeta};
    use hl_qa_l1::qtys::{Sa, Sb};
    use hl_qa_l1::spot_meta::{Pair, SpotMeta, Token};

    const COIN: [u8; 17] = *b"\x03BTC-------------";

    fn fills<const N: usize>(rows: &[(u64, u64, u64)]) -> Fills<N> {
        let rows = rows
            .iter()
            .map(|&(id, size, notional)| Row {
                head: [0; N],
                quantity: Quantity { id, size: Sa(size), notional: Sb(notional) },
                tail: [0; 3],
            })
            .collect();
        Fills { rows, pad: [0; 4], oid: 77, coin: COIN }
    }

    fn perp_meta() -> PerpMeta {
        let row = |sz_decimals| AssetInfo { head: [0; 0x1d], sz_decimals, tail: [0; 2] };
        PerpMeta { universe: vec![row(5), row(2), row(7)], pad: [0; 7], dex: 1 }
    }

    fn spot_meta() -> SpotMeta {
        let token = |sz_decimals, wei_decimals| Token { head: [0; 0x48], sz_decimals, wei_decimals, tail: [0; 0x158 - 0x4a] };
        let pair = |base, quote| Pair { tokens: [base, quote], pad: [0; 2] };
        SpotMeta { universe: vec![pair(1, 0), pair(0, 1), pair(9, 0)], tokens: vec![token(8, 8), token(2, 5)] }
    }

    /// (size, price) of a filled summary; None if unfilled. The coin and order id always pass through.
    fn numbers(s: Summary) -> Option<(f64, f64)> {
        match s {
            Summary::Filled { tail, coin, sz } => {
                assert_eq!((tail.oid, coin), (77, COIN));
                Some((sz, tail.px))
            }
            Summary::Unfilled { coin, oid } => {
                assert_eq!((oid, coin), (77, COIN));
                None
            }
        }
    }

    #[test]
    fn perp_sums_rows_and_scales() {
        // 150 / 10^2 and (700 + 800) / 150 = 10 / 10^(6 - 2)
        assert_eq!(numbers(perp(&fills(&[(10_001, 100, 700), (10_001, 50, 800)]), &perp_meta())), Some((1.5, 0.001)));
    }

    #[test]
    fn spot_uses_base_size_and_quote_wei_decimals() {
        // base token 1 (2 size decimals), quote token 0 (8 wei decimals): price digits 8 - 2
        assert_eq!(numbers(spot(&fills(&[(0, 100, 5_000_000)]), &spot_meta())), Some((1.0, 0.05)));
    }

    #[test]
    fn unfilled() {
        let cases: [&[(u64, u64, u64)]; 4] =
            [&[], &[(10_001, 1, 5), (10_000, 1, 5)], &[(10_001, 0, 5)], &[(10_001, 6, 5)]];
        for rows in cases {
            assert_eq!(numbers(perp(&fills(rows), &perp_meta())), None);
            assert_eq!(numbers(spot(&fills(rows), &spot_meta())), None);
        }
        assert_eq!(numbers(perp(&fills(&[(10_001, 5, 5)]), &perp_meta())), Some((0.05, 0.0001)));
    }

    #[test]
    fn additions_saturate() {
        let rows = [(10_001, u64::MAX, u64::MAX), (10_001, 1, 1)];
        assert_eq!(numbers(perp(&fills(&rows), &perp_meta())), Some((u64::MAX as f64 / 100.0, 0.0001)));
    }

    #[test]
    #[should_panic(expected = "unwrap()` on a `None`")]
    fn perp_asset_of_another_dex_panics() {
        perp(&fills(&[(1, 1, 5)]), &perp_meta());
    }

    #[test]
    #[should_panic(expected = "subtract with overflow")]
    fn more_than_six_size_decimals_panics() {
        perp(&fills(&[(10_002, 1, 5)]), &perp_meta());
    }

    #[test]
    #[should_panic(expected = "index out of bounds")]
    fn unknown_pair_panics() {
        spot(&fills(&[(3, 1, 5)]), &spot_meta());
    }

    #[test]
    #[should_panic(expected = "unwrap()` on a `None`")]
    fn unknown_token_panics() {
        spot(&fills(&[(2, 1, 5)]), &spot_meta());
    }
}
