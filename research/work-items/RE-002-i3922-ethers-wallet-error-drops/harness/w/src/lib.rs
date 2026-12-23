#[inline(never)]
pub fn take(r: Result<u8, ethers_signers::WalletError>) -> u8 { r.unwrap() }
