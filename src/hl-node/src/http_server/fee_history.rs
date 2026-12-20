//! Decode the parameter shapes accepted by the fee-history callback before
//! entering the local service's historical data path.

use evm_rpc::{
    FeeHistoryRange, NumberSelector, compute_fee_history_range, parse_number_text,
    validate_reward_percentiles,
};
use serde::Deserialize;
use serde_json::Value;

#[derive(Deserialize)]
struct NamedParams {
    #[serde(alias = "blockCount")]
    block_count: Value,
    #[serde(alias = "newestBlock")]
    newest_block: String,
    #[serde(alias = "rewardPercentiles")]
    reward_percentiles: Option<Vec<f64>>,
}

struct Request {
    count: u64,
    newest: NumberSelector,
    rewards: Option<Vec<f64>>,
}

#[derive(Debug, PartialEq)]
pub(super) enum Admission {
    Empty,
    History {
        range: FeeHistoryRange,
        rewards: Option<Vec<f64>>,
    },
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Error {
    Missing,
    InvalidParams,
    InvalidPercentiles,
    InvalidRange,
}

impl Error {
    pub(super) fn response(&self, id: &str) -> String {
        let message = match self {
            Self::Missing | Self::InvalidParams => "Invalid params",
            Self::InvalidPercentiles => "invalid reward percentiles",
            Self::InvalidRange => "invalid block range",
        };
        let data = if *self == Self::Missing {
            r#","data":"No more params""#
        } else {
            ""
        };
        format!(
            r#"{{"jsonrpc":"2.0","id":{id},"error":{{"code":-32602,"message":"{message}"{data}}}}}"#
        )
    }
}

fn count(value: &Value) -> Option<u64> {
    if let Some(number) = value.as_u64() {
        return Some(number);
    }
    let text = value.as_str()?;
    let (digits, radix) = match text.as_bytes() {
        [b'0', b'x' | b'X', ..] => (&text[2..], 16),
        [b'0', b'o' | b'O', ..] => (&text[2..], 8),
        [b'0', b'b' | b'B', ..] => (&text[2..], 2),
        _ => (text, 10),
    };
    digits.chars().filter(|&c| c != '_').try_fold(0u64, |n, c| {
        n.checked_mul(u64::from(radix))?
            .checked_add(u64::from(c.to_digit(radix)?))
    })
}

impl Request {
    fn parse(raw: Option<&[u8]>) -> Result<Self, Error> {
        let raw = raw.ok_or(Error::Missing)?.trim_ascii();
        match raw.first() {
            Some(b'{') => {
                let named: NamedParams =
                    serde_json::from_slice(raw).map_err(|_| Error::InvalidParams)?;
                Ok(Self {
                    count: count(&named.block_count).ok_or(Error::InvalidParams)?,
                    newest: parse_number_text(&named.newest_block)
                        .map_err(|_| Error::InvalidParams)?,
                    rewards: named.reward_percentiles,
                })
            }
            Some(b'[') => {
                let args: Vec<Value> =
                    serde_json::from_slice(raw).map_err(|_| Error::InvalidParams)?;
                let mut args = args.into_iter();
                let count =
                    count(&args.next().ok_or(Error::Missing)?).ok_or(Error::InvalidParams)?;
                let newest = args.next().ok_or(Error::Missing)?;
                let newest = parse_number_text(newest.as_str().ok_or(Error::InvalidParams)?)
                    .map_err(|_| Error::InvalidParams)?;
                let rewards = args
                    .next()
                    .map(serde_json::from_value::<Option<Vec<f64>>>)
                    .transpose()
                    .map_err(|_| Error::InvalidParams)?
                    .flatten();
                Ok(Self {
                    count,
                    newest,
                    rewards,
                })
            }
            _ => Err(Error::InvalidParams),
        }
    }
}

pub(super) fn admit(raw: Option<&[u8]>, latest: impl FnOnce() -> u64) -> Result<Admission, Error> {
    let request = Request::parse(raw)?;
    if request.count == 0 {
        return Ok(Admission::Empty);
    }
    if let Some(rewards) = request.rewards.as_deref() {
        validate_reward_percentiles(rewards).map_err(|_| Error::InvalidPercentiles)?;
    }
    let height = request.newest.number.unwrap_or_else(latest);
    let range = compute_fee_history_range(request.count, request.newest, height)
        .map_err(|_| Error::InvalidRange)?
        .ok_or(Error::InvalidRange)?;
    Ok(Admission::History {
        range,
        rewards: request.rewards,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn required_inputs_precede_empty_success_and_optional_checks() {
        for raw in [
            r#"[0,"latest",[99,1]]"#,
            r#"{"newestBlock":"latest","blockCount":"0x0","rewardPercentiles":[99,1]}"#,
            r#"{"block_count":"_","newest_block":"earliest","reward_percentiles":null}"#,
        ] {
            assert_eq!(
                admit(Some(raw.as_bytes()), || panic!("empty queried the tip")),
                Ok(Admission::Empty)
            );
        }
        for raw in ["[]", "[0]"] {
            assert_eq!(admit(Some(raw.as_bytes()), || 0), Err(Error::Missing));
        }
        for raw in [
            r#"[0,"bad"]"#,
            r#"[0,12]"#,
            r#"[0,"latest",["bad"]]"#,
            r#"{"block_count":0,"blockCount":1,"newest_block":"latest"}"#,
        ] {
            assert_eq!(admit(Some(raw.as_bytes()), || 0), Err(Error::InvalidParams));
        }
    }

    #[test]
    fn positive_count_checks_percentiles_then_range() {
        for (raw, expected_range, expected_rewards) in [
            (
                r#"["0b1_0","0x8"]"#,
                FeeHistoryRange { oldest_block: 7, newest_block: 8, count: 2 },
                None,
            ),
            (
                r#"["0O10","0x8",null]"#,
                FeeHistoryRange { oldest_block: 4, newest_block: 8, count: 5 },
                None,
            ),
            (
                r#"["0Xff","0x8",[],false]"#,
                FeeHistoryRange { oldest_block: 4, newest_block: 8, count: 5 },
                Some(vec![]),
            ),
        ] {
            assert_eq!(
                admit(Some(raw.as_bytes()), || panic!("number queried the tip")),
                Ok(Admission::History {
                    range: expected_range,
                    rewards: expected_rewards,
                })
            );
        }
        for raw in [r#"[1,"0xffffffffffffffff"]"#, r#"[1,"pending"]"#] {
            assert_eq!(admit(Some(raw.as_bytes()), || 42), Err(Error::InvalidRange));
        }
        assert_eq!(
            admit(Some(br#"[1,"pending",[80,3]]"#), || panic!(
                "invalid percentiles queried the tip"
            )),
            Err(Error::InvalidPercentiles)
        );
        assert_eq!(
            admit(Some(br#"["18446744073709551616","latest"]"#), || 0),
            Err(Error::InvalidParams)
        );
    }
}
