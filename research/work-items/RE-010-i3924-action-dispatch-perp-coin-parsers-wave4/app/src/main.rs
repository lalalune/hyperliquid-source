#![forbid(unsafe_code)]

mod parsers;

use std::hint::black_box;
use ext::{DispatchError, Unval};
use parsers::{Exchange, LiveAux, NoopAux};

fn main() {
    black_box(parsers::drv_coin_noop());
    black_box(parsers::drv_coin_live());
    black_box(parsers::drv_perp_noop());
    black_box(parsers::drv_perp_live());
    black_box(
        parsers::drv_dex_noop
            as fn(&Exchange<NoopAux>, &Unval<String>) -> Result<u64, DispatchError>,
    );
    black_box(
        parsers::drv_dex_live
            as fn(&Exchange<LiveAux>, &Unval<String>) -> Result<u64, DispatchError>,
    );
    black_box(parsers::keep_find as fn(&str) -> Option<usize>);
    black_box(parsers::keep_split as fn(&str) -> Option<&str>);
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::offset_of;
    use ext::{Perp, PerpDex, PerpDexs};

    fn make_noop_exchange() -> Exchange<NoopAux> {
        Exchange {
            _pad0: [0; 0x7c0],
            aux: NoopAux,
            perp_dexs: PerpDexs { _pad: [0; 0x20] },
        }
    }

    fn make_live_exchange() -> Exchange<LiveAux> {
        Exchange {
            _pad0: [0; 0x7c0],
            aux: LiveAux([0; 0xb70]),
            perp_dexs: PerpDexs { _pad: [0; 0x20] },
        }
    }

    #[test]
    fn exchange_perp_dexs_offsets_match_node115() {
        assert_eq!(offset_of!(Exchange<NoopAux>, perp_dexs), 0x7c0);
        assert_eq!(offset_of!(Exchange<LiveAux>, perp_dexs), 0x1330);
        assert_eq!(core::mem::size_of::<DispatchError>(), 0x70);
        assert_eq!(
            core::mem::size_of::<Result<(&PerpDex, Perp), DispatchError>>(),
            0x70
        );
    }

    #[test]
    fn unval_length_100_boundary_matches_node115() {
        let ok100 = Unval("a".repeat(100));
        assert_eq!(ok100.validate().map(String::len), Ok(100));

        let err101 = Unval("a".repeat(101));
        assert_eq!(err101.validate(), Err(DispatchError::TooLong));
    }

    #[test]
    fn parsers_reject_overlong_and_delegate_valid_coins() {
        let ex_noop = make_noop_exchange();
        let ex_live = make_live_exchange();

        let overlong = Unval("x".repeat(101));
        assert_eq!(
            parsers::parse_perp_coin(&ex_noop, &overlong).err(),
            Some(DispatchError::TooLong)
        );
        assert_eq!(
            parsers::parse_perp_only(&ex_live, &overlong).err(),
            Some(DispatchError::TooLong)
        );
        assert_eq!(
            parsers::drv_dex_noop(&ex_noop, &overlong).err(),
            Some(DispatchError::TooLong)
        );

        let prefixed = Unval("xyz:ETH".to_owned());
        assert_eq!(
            parsers::parse_perp_coin(&ex_noop, &prefixed).err(),
            Some(DispatchError::Err156)
        );
        assert_eq!(
            parsers::parse_perp_only(&ex_noop, &prefixed).err(),
            Some(DispatchError::Err156)
        );
        assert_eq!(
            parsers::drv_dex_live(&ex_live, &prefixed).err(),
            Some(DispatchError::Err156)
        );

        let plain = Unval("BTC".to_owned());
        assert_eq!(
            parsers::parse_perp_coin(&ex_live, &plain).err(),
            Some(DispatchError::Err156)
        );
    }
}
