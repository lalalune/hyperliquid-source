use node115_alt_trading_action_serialize::Action;
use serde::Serialize;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn encode(a: &Action) -> Result<Vec<u8>, rmp_serde::encode::Error> {
    rmp_serde::to_vec_named(a)
}
fn main() {
    std::hint::black_box(update as fn(&_) -> _);
    std::hint::black_box(encode as fn(&_) -> _);
}

mod modify {
    use super::ids::Id;
    use node115_alt_trading_action_serialize::types::{is_default, Order};
    use serde::Serialize;

    #[derive(Serialize)]
    pub struct ModifyAction {
        pub oid: Id,
        pub order: Order,
        #[serde(skip_serializing_if = "is_default")]
        pub a: bool,
    }
}
mod ids {
    use super::*;
    use node115_alt_trading_action_serialize::hex::to_hex_raw;
    pub enum Id {
        Order(u64),
        Client([u8; 16]),
    }

    impl Serialize for Id {
        fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            match self {
                Self::Order(oid) => serializer.serialize_u64(*oid),
                Self::Client(bytes) => {
                    let mut text = [0; 34];
                    serializer.serialize_str(to_hex_raw(&mut text, bytes, false))
                }
            }
        }
    }
}
#[derive(Serialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum Update {
    Modify(modify::ModifyAction),
    Cancel(node115_alt_trading_action_serialize::payloads::CancelAction),
    BatchModify(node115_alt_trading_action_serialize::payloads::BatchModifyAction),
}
fn update(a: &Update) -> Result<Vec<u8>, rmp_serde::encode::Error> {
    rmp_serde::to_vec_named(a)
}

#[cfg(test)]
mod tests {
    use super::*;
    use node115_alt_trading_action_serialize::types::{Order, OrderTypeWire, Tif};

    fn sample(oid: ids::Id, a: bool) -> Update {
        let order = Order {
            asset: 1,
            is_buy: true,
            limit_px: 100_000_000,
            sz: 1,
            reduce_only: false,
            order_type: OrderTypeWire::Limit { tif: Tif::Gtc },
            cloid: None,
        };
        Update::Modify(modify::ModifyAction { oid, order, a })
    }

    #[test]
    fn unsigned_boundaries_and_optional_flag() {
        for (n, wire) in [
            (0, &[0][..]),
            (127, &[127]),
            (128, &[0xcc, 128]),
            (256, &[0xcd, 1, 0]),
            (u64::MAX, &[0xcf, 255, 255, 255, 255, 255, 255, 255, 255]),
        ] {
            let bytes = update(&sample(ids::Id::Order(n), false)).unwrap();
            let prefix = b"\x83\xa4type\xa6modify\xa3oid";
            assert!(bytes.starts_with(&[&prefix[..], wire, b"\xa5order"].concat()));
            let flagged = update(&sample(ids::Id::Order(n), true)).unwrap();
            assert_eq!(flagged[0], 0x84);
            assert_eq!(flagged[1..], [&bytes[1..], b"\xa1a\xc3"].concat());
        }
    }

    #[test]
    fn fixed_width_client_id() {
        let mut id = [0; 16];
        id[15] = 0xaf;
        let action = sample(ids::Id::Client(id), false);
        assert!(update(&action).unwrap().starts_with(
            b"\x83\xa4type\xa6modify\xa3oid\xd9\x220x000000000000000000000000000000af\xa5order"
        ));
        assert!(rmp_serde::to_vec(&action)
            .unwrap()
            .starts_with(b"\x93\xa6modify\xd9\x220x000000000000000000000000000000af"));
    }
}
