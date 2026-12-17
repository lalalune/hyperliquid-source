use node115_alt_trading_action_serialize::types::PriorityRate;
pub mod grouping {
    use super::*;
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    pub enum GroupingSerde {
        Na,
        NormalTpsl,
        PositionTpsl,
        P(PriorityRate),
    }
    #[derive(Serialize, Clone)]
    #[serde(into = "GroupingSerde")]
    pub enum Grouping {
        Na,
        NormalTpsl,
        PositionTpsl,
        P(PriorityRate),
    }
    impl From<Grouping> for GroupingSerde {
        fn from(g: Grouping) -> Self {
            match g {
                Grouping::Na => Self::Na,
                Grouping::NormalTpsl => Self::NormalTpsl,
                Grouping::PositionTpsl => Self::PositionTpsl,
                Grouping::P(rate) => Self::P(rate),
            }
        }
    }
}
use grouping::Grouping;
use serde::Serialize;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(Serialize)]
#[serde(tag = "type")]
pub enum Update {
    Order(Operations),
    Other(Other),
}
#[derive(Serialize)]
pub enum Operations {
    Order { grouping: Grouping },
    More { left: Grouping, right: Grouping },
}
#[derive(Serialize)]
pub enum Other {
    Many {
        one: Grouping,
        two: Grouping,
        three: Grouping,
    },
    More {
        a: Grouping,
        b: Grouping,
        c: Grouping,
    },
}
fn main() {
    std::hint::black_box(serde_json::to_vec::<Update> as fn(&_) -> _);
    std::hint::black_box(rmp_serde::to_vec_named::<Update> as fn(&_) -> _);
}

#[cfg(test)]
mod tests {
    use super::*;
    use grouping::GroupingSerde;

    #[test]
    fn units_keep_their_spelling() {
        for (g, key) in [
            (Grouping::Na, "na"),
            (Grouping::NormalTpsl, "normalTpsl"),
            (Grouping::PositionTpsl, "positionTpsl"),
        ] {
            let item = Update::Order(Operations::Order { grouping: g });
            let value = serde_json::to_value(&item).unwrap();
            assert_eq!(value["Order"]["grouping"], key);
            let mut expected = b"\x82\xa4type\xa5Order\xa5Order\x81\xa8grouping".to_vec();
            expected.push(0xa0 | key.len() as u8);
            expected.extend(key.as_bytes());
            assert_eq!(rmp_serde::to_vec_named(&item).unwrap(), expected);
        }
    }

    #[test]
    fn priority_is_an_unsigned_newtype() {
        for n in [0, 127, 128, u32::MAX] {
            let g = Grouping::P(PriorityRate(n));
            assert_eq!(serde_json::to_string(&g).unwrap(), format!("{{\"p\":{n}}}"));
            let wrapped = rmp_serde::to_vec_named(&g).unwrap();
            assert!(wrapped.starts_with(b"\x81\xa1p"));
            assert_eq!(
                wrapped,
                rmp_serde::to_vec_named(&GroupingSerde::P(PriorityRate(n))).unwrap()
            );
        }
    }
}
