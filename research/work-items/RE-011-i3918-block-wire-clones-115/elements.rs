// RE-011 #3918. Out-of-line element clones for the block vector probe. MIT.
impl Clone for Header {
    #[inline(never)]
    fn clone(&self) -> Self {
        Header {
            parent_hash: self.parent_hash.clone(),
            ommers_hash: self.ommers_hash.clone(),
            beneficiary: self.beneficiary.clone(),
            state_root: self.state_root.clone(),
            transactions_root: self.transactions_root.clone(),
            receipts_root: self.receipts_root.clone(),
            logs_bloom: self.logs_bloom.clone(),
            difficulty: self.difficulty.clone(),
            number: self.number.clone(),
            gas_limit: self.gas_limit.clone(),
            gas_used: self.gas_used.clone(),
            timestamp: self.timestamp.clone(),
            extra_data: self.extra_data.clone(),
            mix_hash: self.mix_hash.clone(),
            nonce: self.nonce.clone(),
            base_fee_per_gas: self.base_fee_per_gas.clone(),
            withdrawals_root: self.withdrawals_root.clone(),
            blob_gas_used: self.blob_gas_used.clone(),
            excess_blob_gas: self.excess_blob_gas.clone(),
            parent_beacon_block_root: self.parent_beacon_block_root.clone(),
            requests_hash: self.requests_hash.clone(),
            block_access_list_hash: self.block_access_list_hash.clone(),
            slot_number: self.slot_number.clone(),
        }
    }
}
impl Clone for TransactionSigned {
    #[inline(never)]
    fn clone(&self) -> Self {
        match self {
            Self::Legacy(item) => Self::Legacy(item.clone()),
            Self::Eip2930(item) => Self::Eip2930(item.clone()),
            Self::Eip1559(item) => Self::Eip1559(item.clone()),
            Self::Eip4844(item) => Self::Eip4844(item.clone()),
            Self::Eip7702(item) => Self::Eip7702(item.clone()),
        }
    }
}
impl Clone for TxEip4844Wire {
    #[inline(never)]
    fn clone(&self) -> Self {
        Self {
            chain_id: self.chain_id.clone(),
            nonce: self.nonce.clone(),
            gas_limit: self.gas_limit.clone(),
            max_fee_per_gas: self.max_fee_per_gas.clone(),
            max_priority_fee_per_gas: self.max_priority_fee_per_gas.clone(),
            to: self.to.clone(),
            value: self.value.clone(),
            access_list: self.access_list.clone(),
            blob_versioned_hashes: self.blob_versioned_hashes.clone(),
            max_fee_per_blob_gas: self.max_fee_per_blob_gas.clone(),
            input: self.input.clone(),
        }
    }
}
macro_rules! signed_clone {
    ($payload:ty, $attr:meta) => {
        impl Clone for Signed<$payload> {
            #[$attr]
            fn clone(&self) -> Self {
                Self {
                    tx: self.tx.clone(),
                    signature: self.signature.clone(),
                    hash: self.hash.clone(),
                }
            }
        }
    };
}
signed_clone!(TxLegacyWire, inline(never));
signed_clone!(TxEip2930Wire, inline(never));
signed_clone!(TxEip1559Wire, inline(never));
signed_clone!(TxEip4844Wire, inline(always));
signed_clone!(TxEip7702<SignedAuthorization>, inline(never));
