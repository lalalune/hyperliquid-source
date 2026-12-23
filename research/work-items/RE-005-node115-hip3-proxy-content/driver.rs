//! Buffered HIP-3 proxy payload. Keep the Order serializer in its defining crate.
use node115_alt_trading_action_serialize::{
    payloads::OrderAction,
    types::{DecimalString, Oid},
    unvalidated::{Unvalidated, UnvalidatedVec},
    vote_global::{AssetWire, User},
};
use serde::{__private229::ser::ContentSerializer, ser::SerializeStruct, Serialize, Serializer};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(Serialize)]
struct Cancel {
    a: AssetWire,
    o: Oid,
}

struct CancelAction {
    cancels: UnvalidatedVec<Cancel>,
    f: bool,
}

// Keep the two field writes in the newtype variant writer, as in RE-005-hip3-cancel-250d8a0.
impl Serialize for CancelAction {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut fields = s.serialize_struct("CancelAction", if self.f { 2 } else { 1 })?;
        fields.serialize_field("cancels", &self.cancels)?;
        if self.f {
            fields.serialize_field("f", &self.f)?;
        }
        fields.end()
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)]
enum Hip3StarProxyOperation {
    ModifyApproval(bool),
    ModifyBackstopLiquidatorApproval(bool),
    SetReduceOnly(bool),
    Cancel(CancelAction),
    CancelAll {
        assets: Option<UnvalidatedVec<AssetWire>>,
    },
    Order(OrderAction),
    SendAsset {
        destination: User,
        amount: Unvalidated<DecimalString>,
    },
}

fn keep<E: serde::ser::Error>() {
    std::hint::black_box(Hip3StarProxyOperation::serialize::<ContentSerializer<E>> as *const ());
    std::hint::black_box(OrderAction::serialize::<ContentSerializer<E>> as *const ());
}

fn main() {
    keep::<serde_json::Error>();
    keep::<rmp_serde::encode::Error>();
}

#[cfg(test)]
mod tests {
    use super::*;
    use node115_alt_trading_action_serialize::{
        types::{Address, H160},
        unvalidated::UnvalidatedCollection,
    };
    use serde::__private229::ser::Content;

    fn buffered<E: serde::ser::Error>(p: &Hip3StarProxyOperation) -> Content {
        p.serialize(ContentSerializer::<E>::new()).unwrap()
    }

    #[test]
    fn proxy_suffixes_from_perp_wire() {
        let mut seen = [[false; 8]; 2];
        for line in include_str!("../RE-005-node115-perp-wire/records.tsv")
            .lines()
            .skip(1)
        {
            let cols: Vec<_> = line.split('\t').collect();
            let i: usize = cols[3].parse().unwrap();
            let (slot, name, op) = match cols[2] {
                "4" => {
                    let values = [
                        0,
                        1,
                        127,
                        128,
                        255,
                        256,
                        65535,
                        65536,
                        u32::MAX,
                        0,
                        0,
                        u32::MAX,
                        0,
                        1,
                        127,
                        128,
                    ];
                    let assets = (i != 1).then(|| {
                        let n = [0, 0, 2, 3, 4, 5, 15, 16][i];
                        UnvalidatedVec(UnvalidatedCollection(
                            values[..n].iter().copied().map(AssetWire).collect(),
                        ))
                    });
                    (0, "cancelAll", Hip3StarProxyOperation::CancelAll { assets })
                }
                "6" => {
                    let address = H160(std::array::from_fn(|j| (20 + i + j) as u8));
                    let text = if i == 0 {
                        String::new()
                    } else {
                        format!("amountπ{i}")
                    };
                    (
                        1,
                        "sendAsset",
                        Hip3StarProxyOperation::SendAsset {
                            destination: User(Address(address)),
                            amount: Unvalidated(DecimalString(text)),
                        },
                    )
                }
                _ => continue,
            };
            assert!(!seen[slot][i]);
            seen[slot][i] = true;
            let content = buffered::<rmp_serde::encode::Error>(&op);
            let json = buffered::<serde_json::Error>(&op);
            assert_eq!(
                serde_json::to_vec(&content).unwrap(),
                serde_json::to_vec(&json).unwrap()
            );
            for (column, bytes) in [
                (4, rmp_serde::to_vec(&content).unwrap()),
                (5, rmp_serde::to_vec_named(&content).unwrap()),
            ] {
                assert_eq!(&bytes[..2], &[0x81, 0xa0 + name.len() as u8]);
                assert_eq!(&bytes[2..2 + name.len()], name.as_bytes());
                let hex: String = bytes.iter().map(|x| format!("{x:02x}")).collect();
                assert!(
                    cols[column].ends_with(&hex),
                    "{name} case {i} column {column} {hex}"
                );
            }
        }
        assert_eq!(seen, [[true; 8]; 2]);
    }

    #[test]
    fn amount_is_wrapped_twice_before_writing() {
        let op = Hip3StarProxyOperation::SendAsset {
            destination: User(Address(H160([0; 20]))),
            amount: Unvalidated(DecimalString("123".into())),
        };
        let Content::StructVariant("Hip3StarProxyOperation", 6, "sendAsset", fields) =
            buffered::<serde_json::Error>(&op)
        else {
            panic!()
        };
        let [("destination", Content::NewtypeStruct("User", address)), ("amount", Content::NewtypeStruct("Unvalidated", amount))] =
            fields.as_slice()
        else {
            panic!()
        };
        assert!(matches!(**address, Content::NewtypeStruct("Address", _)));
        assert!(matches!(
            **amount,
            Content::NewtypeStruct("DecimalString", _)
        ));
    }
}
