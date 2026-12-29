#![crate_type = "lib"]

#[cfg(test)]
mod tests;

#[repr(u8)]
#[cfg_attr(test, derive(Clone, Copy, Debug, PartialEq, Eq))]
pub enum Field {
    ParentHash,
    OmmersHash,
    Beneficiary,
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
pub fn target_fn(input: &[u8]) -> FieldResult {
    use FieldResult::Parsed;

    match input {
        b"parentHash" => Parsed(Field::ParentHash),
        b"ommersHash" | b"sha3Uncles" => Parsed(Field::OmmersHash),
        b"beneficiary" | b"miner" => Parsed(Field::Beneficiary),
        b"stateRoot" => Parsed(Field::StateRoot),
        b"transactionsRoot" => Parsed(Field::TransactionsRoot),
        b"receiptsRoot" => Parsed(Field::ReceiptsRoot),
        b"logsBloom" => Parsed(Field::LogsBloom),
        b"difficulty" => Parsed(Field::Difficulty),
        b"number" => Parsed(Field::Number),
        b"gasLimit" => Parsed(Field::GasLimit),
        b"gasUsed" => Parsed(Field::GasUsed),
        b"timestamp" => Parsed(Field::Timestamp),
        b"extraData" => Parsed(Field::ExtraData),
        b"mixHash" => Parsed(Field::MixHash),
        b"nonce" => Parsed(Field::Nonce),
        b"baseFeePerGas" => Parsed(Field::BaseFeePerGas),
        b"withdrawalsRoot" => Parsed(Field::WithdrawalsRoot),
        b"blobGasUsed" => Parsed(Field::BlobGasUsed),
        b"excessBlobGas" => Parsed(Field::ExcessBlobGas),
        b"parentBeaconBlockRoot" => Parsed(Field::ParentBeaconBlockRoot),
        b"requestsHash" => Parsed(Field::RequestsHash),
        b"blockAccessListHash" => Parsed(Field::BlockAccessListHash),
        b"slotNumber" => Parsed(Field::SlotNumber),
        _ => Parsed(Field::Ignore),
    }
}
