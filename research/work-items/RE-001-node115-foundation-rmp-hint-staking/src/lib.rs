use alt_state_decode::User;
use serde::Deserialize;

#[derive(Deserialize, Eq, Ord, PartialEq, PartialOrd)]
pub struct UnvalidatedKeyword(pub String);

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Hint {
    DateTime,
    Date,
    String,
    ShortString,
    HlPerp,
    UInt,
    UDecimal,
}

#[derive(Deserialize)]
pub enum StakingLink {
    Requested { staking_user: User },
    TradingUser { staking_user: User },
    StakingUser { trading_user: User },
}

use alt_state_decode::L1Map;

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

consumers!(staking, User, StakingLink);
consumers!(keyword, UnvalidatedKeyword, Hint);
consumers!(text, String, Hint);
