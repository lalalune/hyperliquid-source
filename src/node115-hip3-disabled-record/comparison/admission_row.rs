// Admission needs the row selected by the name even if its PDI differs
// from its vector position. Validate the full asset before exposing it.
#[inline(never)]
pub fn admission_row<'a>(
    exchange: &'a ExchangeCh7c0,
    coin: &&String,
) -> Result<&'a Clearinghouse, LookupError> {
    Ok(resolve_pair(exchange, coin)?.1)
}

// Iterate borrowed names, as in the single-entry list at the halt site.
enum AdmissionError {
    Lookup(LookupError),
    DifferentPdi,
}

fn check_admission_pdi(
    exchange: &ExchangeCh7c0,
    names: &[&String],
    expected: usize,
) -> Result<(), AdmissionError> {
    for name in names {
        let row = admission_row(exchange, name).map_err(AdmissionError::Lookup)?;
        if row.pdi != expected {
            return Err(AdmissionError::DifferentPdi);
        }
    }
    Ok(())
}
