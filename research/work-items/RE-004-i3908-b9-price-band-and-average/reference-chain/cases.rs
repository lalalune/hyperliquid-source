#[test]
fn reference_chain() {
    use crate::band::{within_band_3c0fe80 as accepts, Ledger};
    use crate::convert::{SpotInfo, SpotMeta, TokenInfo};
    use crate::smallmap::SmallMap;
    use crate::spot_meta::reference_px;
    use std::panic::catch_unwind;
    let row = |sz, wei| TokenInfo {
        pad00: [0; 9],
        sz_decimals: sz,
        wei_decimals: wei,
        pad4a: [0; 270],
    };
    let mut l = Ledger {
        pad00: [0; 2],
        pad40: [0; 87],
        meta: SpotMeta {
            spot_infos: vec![SpotInfo {
                tokens: [1, 0],
                rest: [0; 2],
            }],
            token_infos: vec![row(99, 8), row(6, 1)],
        },
        banded: SmallMap::Deque([(1, false)].into()),
    };
    assert_eq!(reference_px(&l.meta, 1), 100);
    for (sell, price, ok) in [
        (false, 120, true),
        (false, 121, false),
        (true, 80, true),
        (true, 79, false),
    ] {
        assert_eq!(accepts(&l, 0, 0, sell, price), ok);
    }
    // Decimal strings provide an independent u64 range oracle.
    for gap in 0..=255u8 {
        l.meta.token_infos[0].wei_decimals = gap;
        l.meta.token_infos[1].sz_decimals = 0;
        let expected = format!("1{}", "0".repeat(gap as usize)).parse::<u64>();
        assert_eq!(
            catch_unwind(|| reference_px(&l.meta, 1)).ok(),
            expected.ok()
        );
    }
    l.meta.token_infos[0].wei_decimals = 0;
    for size in 1..=255u8 {
        l.meta.token_infos[1].sz_decimals = size;
        assert!(catch_unwind(|| accepts(&l, 0, 0, true, 0)).is_err());
    }
    l.meta.token_infos.clear();
    assert!(catch_unwind(|| accepts(&l, 0, 0, false, 1)).is_err());
    l.meta.spot_infos[0].tokens[1] = 2;
    assert!(accepts(&l, 0, 0, false, 1));
    l.meta.spot_infos[0].tokens[1] = 0;
    l.banded = SmallMap::Tree(Default::default());
    assert!(accepts(&l, 0, 0, false, 1));
}
