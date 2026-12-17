// haltTrading (raw action 3). Only read a HIP-3 schema after classifying
// the selected row. The caller and the charged deployer can differ.
enum HaltAdmissionError {
    Validation(AdmissionError),
    Unauthorized,
    Disabled,
}

fn admit_halt(
    exchange: &ExchangeCh7c0,
    coin: &String,
    caller: [u8; 20],
    deployer_of: impl FnOnce(&Clearinghouse) -> [u8; 20],
    permits: impl FnOnce(&Clearinghouse, &[u8; 20], u8) -> bool,
) -> Result<[u8; 20], HaltAdmissionError> {
    use HaltAdmissionError::*;
    let row = admission_row(exchange, &coin).map_err(|e| Validation(AdmissionError::Lookup(e)))?;
    if row.kind_niche == i64::MIN {
        return Err(Unauthorized);
    }
    if row.flag_468 != 0 {
        return Err(Disabled);
    }
    let deployer = deployer_of(row);
    if caller != deployer && !permits(row, &caller, 12) {
        return Err(Unauthorized);
    }
    check_admission_pdi(exchange, &[coin], row.pdi).map_err(Validation)?;
    Ok(deployer)
}
