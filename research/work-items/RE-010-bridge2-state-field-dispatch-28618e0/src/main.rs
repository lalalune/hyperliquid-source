#![crate_type = "lib"]

#[cfg(test)]
mod tests;

#[repr(u8)]
#[cfg_attr(test, derive(Clone, Copy, Debug, PartialEq, Eq))]
pub enum Field {
    EthIdToDepositVotes,
    FinishedDepositsData,
    Dvp,
    Dvpd,
    Dvs,
    Lfd,
    WithdrawalSignatures,
    WithdrawalFinalizedVotes,
    FinishedWithdrawalToTime,
    ValidatorSetSignatures,
    ValidatorSetFinalizedVotes,
    Bal,
    LastPrunedDepositBlockNumber,
    Oaw,
    R,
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
        b"eth_id_to_deposit_votes" => Parsed(Field::EthIdToDepositVotes),
        b"finished_deposits_data" => Parsed(Field::FinishedDepositsData),
        b"dvp" => Parsed(Field::Dvp),
        b"dvpd" => Parsed(Field::Dvpd),
        b"dvs" => Parsed(Field::Dvs),
        b"lfd" => Parsed(Field::Lfd),
        b"withdrawal_signatures" => Parsed(Field::WithdrawalSignatures),
        b"withdrawal_finalized_votes" => Parsed(Field::WithdrawalFinalizedVotes),
        b"finished_withdrawal_to_time" => Parsed(Field::FinishedWithdrawalToTime),
        b"validator_set_signatures" => Parsed(Field::ValidatorSetSignatures),
        b"validator_set_finalized_votes" => Parsed(Field::ValidatorSetFinalizedVotes),
        b"bal" => Parsed(Field::Bal),
        b"last_pruned_deposit_block_number" => Parsed(Field::LastPrunedDepositBlockNumber),
        b"oaw" => Parsed(Field::Oaw),
        b"r" => Parsed(Field::R),
        _ => Parsed(Field::Ignore),
    }
}
