use alt_state_decode::{agents::MultiSigSigners, book::*, L1Map, Oid, User};
macro_rules! consumers {
    ($name:ident, $key:ty, $value:ty) => {
        pub mod $name {
            use super::*;
            pub type Row = ($key, $value);

            pub fn append(rows: &mut Vec<Row>, row: Row) {
                rows.push(row)
            }

            pub fn collect(rows: Vec<Row>) -> Option<L1Map<$key, $value>> {
                L1Map::from_unique_rows(rows)
            }
        }
    };
}
consumers!(multi, User, MultiSigSigners);
consumers!(perp, User, BookUserState<SizedMarket<PerpMarket>>);
consumers!(spot, User, BookUserState<SizedMarket<SpotMarket>>);
consumers!(trigger_p, Oid, TriggerOrder<SizedMarket<PerpMarket>>);
consumers!(trigger_s, Oid, TriggerOrder<SizedMarket<SpotMarket>>);
consumers!(untrigger_p, Oid, UntriggeredOrder<SizedMarket<PerpMarket>>);
consumers!(untrigger_s, Oid, UntriggeredOrder<SizedMarket<SpotMarket>>);

pub struct SizedMarket<M>(std::marker::PhantomData<M>);
impl<M: Market> Market for SizedMarket<M> {
    type Asset = M::Asset;
    type Sz = Option<M::Sz>;
    type Px = M::Px;
}
