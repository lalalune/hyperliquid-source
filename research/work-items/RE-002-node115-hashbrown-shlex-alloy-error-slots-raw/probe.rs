use std::error::Error;
use alloy_consensus::crypto::InvalidSignatureS;
use shlex::QuoteError;

pub fn main() {
    std::hint::black_box(&InvalidSignatureS as &dyn Error);
    std::hint::black_box(&QuoteError::Nul as &dyn Error);
}
