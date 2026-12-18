use std::error::Error;

#[inline(never)]
fn erase<T: Error + 'static>(value: &T) -> &dyn Error {
    value
}

fn main() {
    #[cfg(lz4)]
    type Receiver = lz4_flex::block::DecompressError;
    #[cfg(http_error)]
    type Receiver = http::Error;
    #[cfg(rpc)]
    type Receiver = jsonrpsee_types::ErrorObjectOwned;
    #[cfg(ethers)]
    type Receiver = ethers_core::types::transaction::eip712::Eip712Error;
    std::hint::black_box(erase::<Receiver> as fn(&Receiver) -> &dyn Error);
}
