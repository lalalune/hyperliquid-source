#![crate_type = "lib"]

#[cfg(test)]
mod tests;

#[repr(u8)]
#[cfg_attr(test, derive(Clone, Copy, Debug, PartialEq, Eq))]
pub enum Field {
    ParentHash,
    OmmersHash,
    Miner,
    StateRoot,
    TransactionsRoot,
    ReceiptsRoot,
    LogsBloom,
    Difficulty,
    Number,
    GasLimit,
    GasUsed,
    Timestamp,
    ExtraData,
    MixHash,
    Nonce,
    BaseFeePerGas,
    WithdrawalsRoot,
    BlobGasUsed,
    ExcessBlobGas,
    ParentBeaconBlockRoot,
    RequestsHash,
    BlockAccessListHash,
    SlotNumber,
    Ignore,
}

// Only Parsed is observed. The opaque alternative models an indirect
// return without assigning a meaning to any bytes beyond the field.
#[repr(u8)]
pub enum FieldResult {
    Opaque([usize; 2]) = 0,
    Parsed(Field) = 9,
}

#[no_mangle]
pub fn target_fn(input: &str) -> FieldResult {
    use FieldResult::Parsed;

    match input {
        "parentHash" => Parsed(Field::ParentHash),
        "ommersHash" | "sha3Uncles" => Parsed(Field::OmmersHash),
        "miner" | "beneficiary" => Parsed(Field::Miner),
        "stateRoot" => Parsed(Field::StateRoot),
        "transactionsRoot" => Parsed(Field::TransactionsRoot),
        "receiptsRoot" => Parsed(Field::ReceiptsRoot),
        "logsBloom" => Parsed(Field::LogsBloom),
        "difficulty" => Parsed(Field::Difficulty),
        "number" => Parsed(Field::Number),
        "gasLimit" => Parsed(Field::GasLimit),
        "gasUsed" => Parsed(Field::GasUsed),
        "timestamp" => Parsed(Field::Timestamp),
        "extraData" => Parsed(Field::ExtraData),
        "mixHash" => Parsed(Field::MixHash),
        "nonce" => Parsed(Field::Nonce),
        "baseFeePerGas" => Parsed(Field::BaseFeePerGas),
        "withdrawalsRoot" => Parsed(Field::WithdrawalsRoot),
        "blobGasUsed" => Parsed(Field::BlobGasUsed),
        "excessBlobGas" => Parsed(Field::ExcessBlobGas),
        "parentBeaconBlockRoot" => Parsed(Field::ParentBeaconBlockRoot),
        "requestsHash" => Parsed(Field::RequestsHash),
        "blockAccessListHash" => Parsed(Field::BlockAccessListHash),
        "slotNumber" => Parsed(Field::SlotNumber),
        _ => Parsed(Field::Ignore),
    }
}
