//! Signed action bodies against RE-010-i3912-signed-action-body-forms: the
//! selector 0x38d96c0, then the Action serializer 0x2bce570, both run from the
//! #115 file by instruction emulation.
use action_wire::user::orders::OrderAction;
use action_wire::user::{encode_order, BodyError, OrderBodyError, SignedBody};

const VECTORS: &str =
    include_str!("../../../research/work-items/RE-010-i3912-signed-action-body-forms/vectors.tsv");

fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn rows() -> impl Iterator<Item = (bool, Vec<u8>, u16, Vec<u8>, Vec<u8>)> {
    VECTORS.lines().skip(1).map(|line| {
        let f: Vec<_> = line.split('\t').collect();
        let tag = u16::from_str_radix(f[2].trim_start_matches("0x"), 16).unwrap();
        (f[0] == "1", hex(f[1]), tag, hex(f[3]), hex(f[4]))
    })
}

#[test]
fn bodies_match_the_target() {
    let (mut accepted, mut refused) = (0, 0);
    let mut wrong = vec![];
    for (permit, body, tag, detail, named) in rows() {
        let got = SignedBody::decode(&body, permit)
            .and_then(|b| Ok(b.named().ok_or(BodyError::MessagePack)?.into_owned()));
        let same = match &got {
            Ok(bytes) => tag == 0x1a2 && *bytes == named,
            Err(error) => {
                let data = match error {
                    BodyError::Selector(b) | BodyError::OrderType(b) => vec![*b],
                    _ => vec![],
                };
                error.tag() == tag && data == detail
            }
        };
        if !same {
            wrong.push(format!(
                "{permit} {body:02x?}\n want {tag:#x} {named:02x?}\n got {got:02x?}"
            ));
        }
        *(if tag == 0x1a2 {
            &mut accepted
        } else {
            &mut refused
        }) += 1;
    }
    assert!(
        wrong.is_empty(),
        "{} differ\n{}",
        wrong.len(),
        wrong[..wrong.len().min(6)].join("\n")
    );
    assert_eq!((accepted, refused), (362, 636));
}

/// 0x37b97a0 wrote every accepted compact order of the corpus back to the same
/// bytes except bit 7 of a row flag.
#[test]
fn compact_orders_round_trip() {
    let mut count = 0;
    for (permit, body, tag, ..) in rows() {
        if tag != 0x1a2 || body[0] != 1 {
            continue;
        }
        let Ok(SignedBody::Order(OrderAction::Order {
            orders,
            grouping,
            builder,
        })) = SignedBody::decode(&body, permit)
        else {
            panic!("not an order: {body:02x?}");
        };
        let again = encode_order(&orders, grouping, builder.as_ref()).unwrap();
        assert_eq!(again.len(), body.len());
        assert!(again
            .iter()
            .zip(&body)
            .all(|(a, b)| a == b || a ^ b == 0x80));
        assert_eq!(
            SignedBody::decode(&again, false),
            Ok(SignedBody::Order(OrderAction::Order {
                orders: orders.clone(),
                grouping,
                builder: builder.clone()
            }))
        );
        if let Some(mut builder) = builder.filter(|b| !b.shares.is_empty()) {
            let share = builder.shares[0];
            builder.shares.resize(256, share);
            let got = encode_order(&orders, grouping, Some(&builder));
            assert_eq!(got, Err(OrderBodyError::TooManyShares));
        }
        count += 1;
    }
    assert_eq!(count, COMPACT);
}

const COMPACT: usize = 203;
