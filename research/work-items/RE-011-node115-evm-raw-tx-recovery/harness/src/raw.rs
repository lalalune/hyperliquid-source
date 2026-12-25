use crate::error::EthApiError;
use alloy_consensus::transaction::{Recovered, SignerRecoverable};
use alloy_eips::Decodable2718;

pub trait SignedTransaction: Sized + SignerRecoverable + Decodable2718 {
    fn try_into_recovered(self) -> Result<Recovered<Self>, Self> {
        match self.recover_signer() {
            Ok(signer) => Ok(Recovered::new_unchecked(self, signer)),
            Err(_) => Err(self),
        }
    }
}
impl<T: SignerRecoverable + Decodable2718> SignedTransaction for T {}

pub fn recover_raw_transaction<T: SignedTransaction>(data: &[u8]) -> Result<Recovered<T>, EthApiError> {
    if data.is_empty() {
        return Err(EthApiError::Empty);
    }
    let transaction = T::decode_2718_exact(data).map_err(|_| EthApiError::FailedToDecode)?;
    SignedTransaction::try_into_recovered(transaction).or(Err(EthApiError::InvalidSignature))
}
