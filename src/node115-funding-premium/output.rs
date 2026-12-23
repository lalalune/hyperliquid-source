use node115_funding_premium::{Book, Config, Fault, Market, premium};

/// Write the three output words observed at #115 0x44d945b..0x44d9470.
///
/// Word 1 doubles as the presence test. When it is zero the other words
/// retain their previous contents and must be ignored. A logical fault
/// leaves the entire buffer unchanged. The returned borrow identifies
/// the same buffer, without requiring a native Rust layout for Option.
pub fn premium_into<'out>(
    output: &'out mut [u64; 3],
    asset: u64,
    oracle: u64,
    market: Market<'_>,
    config: Config<'_>,
    first: Book<'_>,
    second: Book<'_>,
) -> Result<&'out mut [u64; 3], Fault> {
    match premium(asset, oracle, market, config, first, second)? {
        Some(p) => *output = [p.value.to_bits(), p.first_impact, p.second_impact],
        None => output[1] = 0,
    }
    Ok(output)
}
