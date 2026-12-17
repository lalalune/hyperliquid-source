// Action 3, isHalted = false. Resolve permissions on the selected schema,
// then charge its deployer even when a different caller was authorized.
fn admitted_resume<'a>(
    exchange: &mut ExchangeCh7c0,
    coin: String,
    caller: [u8; 20],
    schema_for: impl Fn(&Clearinghouse) -> &'a HaltSchema,
    stake: impl FnOnce(&ExchangeCh7c0, [u8; 20], u8) -> Reply,
    output: &mut [u8; 128],
) -> Result<Option<String>, HaltAdmissionError> {
    let charged = admit_halt(
        exchange,
        &coin,
        caller,
        |row| schema_for(row).deployer,
        |row, user, key| schema_for(row).permits_halt(user, key),
    )?;
    Ok(resume_coin(exchange, coin, charged, stake, output))
}
