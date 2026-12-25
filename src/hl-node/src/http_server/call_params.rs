//! Parameters of `eth_call`, `eth_estimateGas`, `eth_feeHistory`, `eth_getLogs` and
//! `eth_sendRawTransaction`.
//!
//! The names of the structures here are part of the texts that refuse a request. Every request was
//! compared with #115 in `RE-012-i11361-evm-simulation-params`.

use std::collections::BTreeSet;
use std::fmt;

use evm_rpc::{LogBounds, NumberSelector};
use serde::Deserialize;
use serde::de::{Deserializer, Error, MapAccess, Visitor};

use super::block_overrides::BlockOverrides;
use super::rpc_params::RpcError;
use super::state_overrides::StateOverrides;
use super::state_params::{Block, BlockNumber, Bytes, Data, Quantity, read};

/// A transaction to simulate. Unknown fields are ignored, blobs and their proofs among them.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct TransactionRequest {
    pub(super) from: Option<Bytes<20>>,
    pub(super) to: Option<Bytes<20>>,
    pub(super) gas_price: Option<Quantity<16>>,
    pub(super) max_fee_per_gas: Option<Quantity<16>>,
    pub(super) max_priority_fee_per_gas: Option<Quantity<16>>,
    pub(super) max_fee_per_blob_gas: Option<Quantity<16>>,
    pub(super) gas: Option<Quantity<8>>,
    pub(super) value: Option<Quantity<32>>,
    // Read after the object, so its refusals carry the place of the closing brace.
    #[serde(flatten)]
    pub(super) input: TransactionInput,
    /// Read and then dropped, as in #115.
    #[cfg_attr(not(test), expect(dead_code))]
    pub(super) nonce: Option<Quantity<8>>,
    pub(super) chain_id: Option<Quantity<8>>,
    pub(super) access_list: Option<Vec<AccessListItem>>,
    /// The other fields decide the type.
    #[cfg_attr(not(test), expect(dead_code))]
    #[serde(rename = "type")]
    pub(super) kind: Option<Quantity<1>>,
    pub(super) blob_versioned_hashes: Option<Vec<Bytes<32>>>,
    pub(super) authorization_list: Option<Vec<Authorization>>,
}

#[derive(Deserialize)]
pub(super) struct TransactionInput {
    pub(super) input: Option<Data>,
    pub(super) data: Option<Data>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct AccessListItem {
    pub(super) address: Bytes<20>,
    pub(super) storage_keys: Vec<Bytes<32>>,
}

/// A signed authorization of EIP-7702. `yParity` counts before `v`.
/// A simulation only asks whether there is a list, because set-code transactions are refused.
#[cfg_attr(not(test), expect(dead_code))]
pub(super) struct Authorization {
    pub(super) chain_id: Quantity<32>,
    pub(super) address: Bytes<20>,
    pub(super) nonce: Quantity<8>,
    pub(super) r: Quantity<32>,
    pub(super) s: Quantity<32>,
    pub(super) y_parity: Quantity<1>,
}

impl<'de> Deserialize<'de> for Authorization {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Unsigned {
            chain_id: Quantity<32>,
            address: Bytes<20>,
            nonce: Quantity<8>,
        }
        #[derive(Deserialize)]
        struct Helper {
            #[serde(flatten)]
            unsigned: Unsigned,
            r: Quantity<32>,
            s: Quantity<32>,
            #[serde(rename = "yParity")]
            y_parity: Option<Quantity<1>>,
            v: Option<Quantity<1>>,
        }
        let Helper { unsigned: Unsigned { chain_id, address, nonce }, r, s, y_parity, v } =
            Helper::deserialize(deserializer)?;
        let y_parity = y_parity.or(v).ok_or_else(|| D::Error::custom("missing `yParity` or `v`"))?;
        Ok(Self { chain_id, address, nonce, r, s, y_parity })
    }
}

/// What `eth_call` and `eth_estimateGas` simulate.
pub(super) struct Simulation {
    pub(super) request: TransactionRequest,
    /// #115 reads the block and does not use it (`RE-012-i11361-simulation-context`).
    #[cfg_attr(not(test), expect(dead_code))]
    pub(super) block: Option<Block>,
    pub(super) state_overrides: StateOverrides,
    pub(super) block_overrides: BlockOverrides,
}

/// `eth_call`.
pub(super) fn call(raw: Option<&[u8]>) -> Result<Simulation, RpcError> {
    #[derive(Deserialize)]
    struct Named {
        request: TransactionRequest,
        #[serde(alias = "blockId")]
        block_id: Option<Block>,
        #[serde(alias = "stateOverrides")]
        state_overrides: Option<StateOverrides>,
        #[serde(alias = "blockOverrides")]
        block_overrides: Option<BlockOverrides>,
    }
    fn simulation(named: Named) -> Simulation {
        Simulation {
            request: named.request,
            block: named.block_id,
            state_overrides: named.state_overrides.unwrap_or_default(),
            block_overrides: named.block_overrides.unwrap_or_default(),
        }
    }
    read(raw, simulation, |mut params| {
        Ok(simulation(Named {
            request: params.next()?,
            block_id: params.read()?.flatten(),
            state_overrides: params.read()?.flatten(),
            block_overrides: params.read()?.flatten(),
        }))
    })
}

/// `eth_estimateGas`, which has no block overrides.
pub(super) fn estimate(raw: Option<&[u8]>) -> Result<Simulation, RpcError> {
    #[derive(Deserialize)]
    struct Named {
        request: TransactionRequest,
        #[serde(alias = "blockId")]
        block_id: Option<Block>,
        #[serde(alias = "stateOverride")]
        state_override: Option<StateOverrides>,
    }
    fn simulation(named: Named) -> Simulation {
        Simulation {
            request: named.request,
            block: named.block_id,
            state_overrides: named.state_override.unwrap_or_default(),
            block_overrides: BlockOverrides::default(),
        }
    }
    read(raw, simulation, |mut params| {
        Ok(simulation(Named {
            request: params.next()?,
            block_id: params.read()?.flatten(),
            state_override: params.read()?.flatten(),
        }))
    })
}

pub(super) struct FeeHistory {
    pub(super) count: u64,
    pub(super) newest: NumberSelector,
    pub(super) percentiles: Option<Vec<f64>>,
}

/// `eth_feeHistory`.
pub(super) fn fee_history(raw: Option<&[u8]>) -> Result<FeeHistory, RpcError> {
    #[derive(Deserialize)]
    struct Named {
        #[serde(alias = "blockCount")]
        block_count: Quantity<8>,
        #[serde(alias = "newestBlock")]
        newest_block: BlockNumber,
        #[serde(alias = "rewardPercentiles")]
        reward_percentiles: Option<Vec<f64>>,
    }
    fn request(named: Named) -> FeeHistory {
        FeeHistory {
            count: named.block_count.get(),
            newest: named.newest_block.0,
            percentiles: named.reward_percentiles,
        }
    }
    read(raw, request, |mut params| {
        Ok(request(Named {
            block_count: params.next()?,
            newest_block: params.next()?,
            reward_percentiles: params.read()?.flatten(),
        }))
    })
}

/// One value or an array of them. A null matches everything, also inside an array.
#[derive(Default)]
struct Values<const N: usize>(BTreeSet<[u8; N]>);

impl<'de, const N: usize> Deserialize<'de> for Values<N> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Variadic<const N: usize> {
            Value(Option<Bytes<N>>),
            Array(Vec<Option<Bytes<N>>>),
        }
        let values = match Variadic::deserialize(deserializer) {
            Ok(Variadic::Value(value)) => vec![value],
            Ok(Variadic::Array(values)) => values,
            Err(error) => {
                return Err(D::Error::custom(format!("Invalid variadic value or array type: {error}")));
            }
        };
        let values: Option<BTreeSet<_>> = values.into_iter().map(|value| Some(value?.0)).collect();
        Ok(Self(values.unwrap_or_default()))
    }
}

pub(super) struct LogFilter {
    pub(super) bounds: LogBounds,
    pub(super) addresses: BTreeSet<[u8; 20]>,
    pub(super) topics: [BTreeSet<[u8; 32]>; 4],
}

impl<'de> Deserialize<'de> for LogFilter {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = LogFilter;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("Filter object")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                /// Reads a field that may be null and may not come twice.
                fn once<'de, A: MapAccess<'de>, T: Deserialize<'de>>(
                    map: &mut A,
                    name: &'static str,
                    field: &mut Option<Option<T>>,
                ) -> Result<(), A::Error> {
                    if field.is_some() {
                        return Err(A::Error::duplicate_field(name));
                    }
                    *field = Some(map.next_value()?);
                    Ok(())
                }
                let (mut from, mut to, mut hash) = (None, None, None);
                let (mut address, mut topics) = (None, None);
                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "fromBlock" => once::<_, BlockNumber>(&mut map, "fromBlock", &mut from)?,
                        "toBlock" => once::<_, BlockNumber>(&mut map, "toBlock", &mut to)?,
                        "blockHash" => once::<_, Bytes<32>>(&mut map, "blockHash", &mut hash)?,
                        "address" => once::<_, Values<20>>(&mut map, "address", &mut address)?,
                        "topics" => once::<_, Vec<Option<Values<32>>>>(&mut map, "topics", &mut topics)?,
                        key => {
                            let known = &["fromBlock", "toBlock", "address", "topics", "blockHash"];
                            return Err(A::Error::unknown_field(key, known));
                        }
                    }
                }
                let (from, to) = (from.flatten().map(|from| from.0), to.flatten().map(|to| to.0));
                let bounds = match hash.flatten() {
                    Some(_) if from.is_some() || to.is_some() => {
                        return Err(A::Error::custom(
                            "cannot specify both blockHash and fromBlock/toBlock, choose one or the other",
                        ));
                    }
                    Some(Bytes(hash)) => LogBounds::Hash(hash),
                    None => LogBounds::Range(from, to),
                };
                let mut positions: [BTreeSet<[u8; 32]>; 4] = Default::default();
                let topics = topics.flatten().unwrap_or_default();
                if topics.len() > positions.len() {
                    return Err(A::Error::custom("exceeded maximum topics len"));
                }
                for (position, topic) in positions.iter_mut().zip(topics) {
                    *position = topic.unwrap_or_default().0;
                }
                Ok(LogFilter { bounds, addresses: address.flatten().unwrap_or_default().0, topics: positions })
            }
        }
        deserializer.deserialize_any(V)
    }
}

/// `eth_getLogs`.
pub(super) fn log_filter(raw: Option<&[u8]>) -> Result<LogFilter, RpcError> {
    #[derive(Deserialize)]
    struct Named {
        filter: LogFilter,
    }
    read(raw, |named: Named| named.filter, |mut params| params.next())
}

/// `eth_sendRawTransaction`.
pub(super) fn raw_transaction(raw: Option<&[u8]>) -> Result<Vec<u8>, RpcError> {
    #[derive(Deserialize)]
    struct Named {
        bytes: Data,
    }
    read(raw, |named: Named| named.bytes.0, |mut params| Ok(params.next::<Data>()?.0))
}
