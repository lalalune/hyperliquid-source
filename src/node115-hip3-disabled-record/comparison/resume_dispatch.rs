// Included with the +0x7c0 exchange comparison. The caller owns the scratch
// slot. Only the tag is defined on a disabled return.
type Reply = [u8; 112];

fn resume_dispatch(
    exchange: &mut ExchangeCh7c0,
    asset: usize,
    deployer: [u8; 20],
    stake: impl FnOnce(&ExchangeCh7c0, [u8; 20], u8) -> Reply,
    scratch: &mut Reply,
    output: &mut [u8; 128],
) {
    if deployer != [0; 20] {
        let answer = stake(exchange, deployer, 4);
        if answer[..2] != 0x1a2_u16.to_le_bytes() {
            *scratch = answer;
            return dispatch_error(output, scratch);
        }
    }
    match dex_ex_ch7c0_hip3_check_308(exchange, asset) {
        CheckRes::Ok => output[0] = 14,
        CheckRes::Hip3Disabled => {
            scratch[..2].copy_from_slice(&0x178_u16.to_le_bytes());
            dispatch_error(output, scratch);
        }
        _ => unreachable!("resume returns success or disabled for a valid row"),
    }
}

fn dispatch_error(output: &mut [u8; 128], scratch: &Reply) {
    output[16..].copy_from_slice(scratch);
    output[0] = 15;
}
