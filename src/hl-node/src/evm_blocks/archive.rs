//! Translate the execution store to the database schema read by #115 at
//! 0x1968f20. The engine's evm_blocks.bin is a separate checkpoint format.
//! Evidence: RE-009-i3910-{native-archive,archive-encode,tx-hash}.
use super::{StoredEvmBlock, StoredEvmTx};
use alloy_consensus::Header;
use alloy_eips::eip2930::{AccessList, AccessListItem};
use alloy_primitives::{Address, B256, Log, Signature, U256};
use evm_rpc::block_view::EMPTY_ROOT;
use evm_rpc::system_tx::{self, TransactionWire as RpcTransaction};
use node115_archive_block::{
    EvmBlockWire,
    transaction::{TransactionWire, TxEip1559Wire, TxEip2930Wire, TxLegacyWire},
    wire::{
        ArchiveRow, BlockBodyWire, ReceiptWire, SealedBlockWire, SealedHeaderWire, SystemTxWire,
        TransactionSignedWire, TxTypeWire,
    },
};

fn access_list(entries: Vec<system_tx::AccessListItem>) -> AccessList {
    AccessList(
        entries
            .into_iter()
            .map(|item| AccessListItem {
                address: item.address.into(),
                storage_keys: item.storage_keys.into_iter().map(B256::from).collect(),
            })
            .collect(),
    )
}

impl StoredEvmTx {
    fn archive_transaction(&self) -> TransactionWire {
        // Use the same signed fields as the header's transaction root.
        match self.wire() {
            RpcTransaction::Legacy(tx) => TransactionWire::Legacy(TxLegacyWire {
                chain_id: tx.chain_id,
                nonce: tx.nonce,
                gas_price: tx.gas_price,
                gas_limit: tx.gas_limit,
                to: tx.to.map(Address::from).into(),
                value: U256::from_be_bytes(tx.value.to_be_bytes()),
                input: tx.input.into(),
            }),
            RpcTransaction::Eip2930(tx) => TransactionWire::Eip2930(TxEip2930Wire {
                chain_id: tx.chain_id,
                nonce: tx.nonce,
                gas_price: tx.gas_price,
                gas_limit: tx.gas_limit,
                to: tx.to.map(Address::from).into(),
                value: U256::from_be_bytes(tx.value.to_be_bytes()),
                access_list: access_list(tx.access_list),
                input: tx.input.into(),
            }),
            RpcTransaction::Eip1559(tx) => TransactionWire::Eip1559(TxEip1559Wire {
                chain_id: tx.chain_id,
                nonce: tx.nonce,
                gas_limit: tx.gas_limit,
                max_fee_per_gas: tx.max_fee_per_gas,
                max_priority_fee_per_gas: tx.max_priority_fee_per_gas,
                to: tx.to.map(Address::from).into(),
                value: U256::from_be_bytes(tx.value.to_be_bytes()),
                access_list: access_list(tx.access_list),
                input: tx.input.into(),
            }),
            RpcTransaction::Eip4844(_) | RpcTransaction::Eip7702(_) => {
                unreachable!("StoredEvmTx::wire emits types 0, 1 and 2")
            }
        }
    }

    fn archive_signed(&self) -> TransactionSignedWire {
        let sig = &self.signing.signature;
        TransactionSignedWire {
            signature: Signature::from_scalars_and_parity(
                sig.r.to_be_bytes().into(),
                sig.s.to_be_bytes().into(),
                sig.y_parity,
            ),
            transaction: self.archive_transaction(),
        }
    }
}

impl StoredEvmBlock {
    fn archive_row(&self) -> ArchiveRow {
        // Mirror the fields sealed in evm_rpc::block_view::BlockHeader::encode.
        // Header::default would use the empty trie root for state.
        let fields = self.header();
        let header = Header {
            parent_hash: fields.parent_hash.into(),
            state_root: B256::ZERO,
            transactions_root: fields.transactions_root.into(),
            receipts_root: fields.receipts_root.into(),
            logs_bloom: fields.logs_bloom.into(),
            number: fields.number,
            gas_limit: fields.gas_limit,
            gas_used: fields.gas_used,
            timestamp: fields.timestamp,
            base_fee_per_gas: Some(fields.base_fee_per_gas),
            withdrawals_root: Some(EMPTY_ROOT.into()),
            blob_gas_used: Some(0),
            excess_blob_gas: Some(0),
            parent_beacon_block_root: Some(B256::ZERO),
            ..Default::default()
        };
        let body = BlockBodyWire {
            transactions: self
                .transactions
                .iter()
                .map(StoredEvmTx::archive_signed)
                .collect(),
            ommers: Vec::new(),
            withdrawals: Some(Default::default()),
        };
        // EvmBlockStore admits one receipt per ordinary transaction.
        let receipts = self
            .receipts
            .iter()
            .zip(&self.transactions)
            .map(|(receipt, tx)| ReceiptWire {
                tx_type: match tx.tx_type {
                    0 => TxTypeWire::Legacy,
                    1 => TxTypeWire::Eip2930,
                    2 => TxTypeWire::Eip1559,
                    _ => unreachable!("EvmBlockStore admits transaction types 0, 1 and 2"),
                },
                success: receipt.status == 1,
                cumulative_gas_used: receipt.cumulative_gas_used,
                logs: receipt
                    .logs
                    .iter()
                    .map(|log| {
                        Log::new_unchecked(
                            log.address.into(),
                            log.topics.iter().copied().map(B256::from).collect(),
                            log.data.clone().into(),
                        )
                    })
                    .collect(),
            })
            .collect();
        ArchiveRow {
            block: EvmBlockWire::Reth115(SealedBlockWire {
                header: SealedHeaderWire {
                    hash: self.hash.into(),
                    header,
                },
                body,
            }),
            receipts,
            // The execution store supplies system senders but carries no
            // system receipts or read-precompile trace.
            system_txs: self
                .system_transactions
                .iter()
                .map(|tx| SystemTxWire {
                    tx: tx.archive_transaction(),
                    receipt: None,
                    from: Some(tx.from.into()),
                })
                .collect(),
            read_precompile_calls: Default::default(),
            highest_precompile_address: None,
        }
    }

    pub(crate) fn submit_archive<E>(&self, write: impl FnMut(Vec<u8>, Vec<u8>) -> Result<(), E>) {
        // The signed object in the live event already has a cached hash.
        self.archive_row()
            .submit_with(|i, _| self.transactions[i].hash.into(), write);
    }
}
