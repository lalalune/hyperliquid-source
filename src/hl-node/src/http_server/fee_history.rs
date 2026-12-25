//! Admission of an `eth_feeHistory` request: what it asks for, before any block is read.

use evm_rpc::{FeeHistoryRange, compute_fee_history_range, validate_reward_percentiles};

use super::call_params;
use super::rpc_params::RpcError;

#[derive(Debug, PartialEq)]
pub(super) enum Admission {
    Empty,
    History {
        range: FeeHistoryRange,
        rewards: Option<Vec<f64>>,
    },
}

pub(super) fn admit(raw: Option<&[u8]>, latest: impl FnOnce() -> u64) -> Result<Admission, RpcError> {
    let refused = |text: &str| RpcError::Log(evm_rpc::RpcError::invalid_params(text));
    let request = call_params::fee_history(raw)?;
    if request.count == 0 {
        return Ok(Admission::Empty);
    }
    if let Some(rewards) = request.percentiles.as_deref() {
        validate_reward_percentiles(rewards).map_err(|_| refused("invalid reward percentiles"))?;
    }
    let height = request.newest.number.unwrap_or_else(latest);
    let range = compute_fee_history_range(request.count, request.newest, height)
        .map_err(|_| refused("invalid block range"))?
        .ok_or_else(|| refused("invalid block range"))?;
    Ok(Admission::History {
        range,
        rewards: request.percentiles,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refused<T>(text: &str) -> Result<T, RpcError> {
        Err(RpcError::Log(evm_rpc::RpcError::invalid_params(text)))
    }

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
            assert_eq!(admit(Some(raw.as_bytes()), || 0), Err(RpcError::MissingParams));
        }
        for raw in [
            r#"[0,"bad"]"#,
            r#"[0,12]"#,
            r#"[0,"latest",["bad"]]"#,
            r#"{"block_count":0,"blockCount":1,"newest_block":"latest"}"#,
        ] {
            assert!(matches!(admit(Some(raw.as_bytes()), || 0), Err(RpcError::RefusedParams(_))), "{raw}");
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
            assert_eq!(admit(Some(raw.as_bytes()), || 42), refused("invalid block range"));
        }
        assert_eq!(
            admit(Some(br#"[1,"pending",[80,3]]"#), || panic!(
                "invalid percentiles queried the tip"
            )),
            refused("invalid reward percentiles")
        );
        assert!(matches!(
            admit(Some(br#"["18446744073709551616","latest"]"#), || 0),
            Err(RpcError::RefusedParams(_))
        ));
    }
}
