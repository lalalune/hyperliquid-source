"""What belongs to evm, stated by scope (docs/COMPONENTS.md, issue #3918: l1/src/evm). Same form as the lists of the staking, vaults, fees, bridge,
action-wire and transport inventories; rules.py is their file, unchanged.

files    source files of the component, as they occur in panic Locations. evm_rpc/src is evm-rpc, node/src/evm_kvs.rs is node-runtime
roots    types whose module, name or only container puts them in the component
names    literal names that only this component has (a name also found in a function with evidence for something else is dropped)
shared   types that sit in the component and also in another container: leads
"""
# Types whose owner is only probable: type-owners.tsv has them by layer or holder, or the only holder (T3) belongs to another component and the
# reviewed row keeps the owner (coordinator decision 5 of 2026-12-25 on RE-001-node115-ownership-rules).
PROBABLE = {'BuildBlockContext', 'Mempool', 'DestinationChainId', 'ReceiptWire', 'SystemTxWire', 'ReadPrecompileInput', 'ReadPrecompileResult'}
# Wire types whose field or variant names are also those of the public alloy type: names without the derive text give a probable row only.
ALLOY = {'TransactionWire', 'TxTypeWire', 'TxLegacyWire', 'TxEip1559Wire', 'TxEip2930Wire', 'TxEip4844Wire', 'TxEip7702Wire', 'SignedAuthorizationWire', 'TransactionSignedWire',
         'BlockBodyWire', 'SealedHeaderWire', 'SealedBlockWire'}
IN = 'read only inside '
SPEC = {
    'evm': {
        'issue': 3918,
        'files': ['l1/src/evm/'],
        'roots': {
            'HyperEvm': 'l1/src/evm/hyper_evm.rs, by name; field hyper_evm of Exchange', 'EvmState': 'l1/src/evm/evm_state.rs, by name; ' + IN + 'HyperEvm',
            'EvmDbSerde': 'l1/src/evm/evm_db.rs', 'BuildBlockContext': IN + 'HyperEvm', 'Mempool': IN + 'BuildBlockContext',
            'L1ToEvmErc20Transfer': IN + 'HyperEvm', 'L1ToEvmNativeTokenTransfer': IN + 'HyperEvm', 'SendToEvmData': IN + 'L1ToEvmErc20Transfer',
            'EvmUserState': 'reviewed row of type-owners.tsv', 'EvmTxLookup': 'reviewed row', 'EvmBlockWire': 'reviewed row', 'DestinationChainId': 'row by holder',
            'SealedBlockWire': 'read inside HyperEvm, BuildBlockContext and EvmArchiveBlock (storage); reviewed row', 'SealedHeaderWire': IN + 'SealedBlockWire', 'BlockBodyWire': IN + 'SealedBlockWire',
            'TransactionSignedWire': IN + 'BlockBodyWire and Mempool', 'TransactionWire': 'reviewed row', 'TxTypeWire': 'reviewed row',
            'TxLegacyWire': IN + 'TransactionSignedWire and SystemTxWire', 'TxEip1559Wire': IN + 'the same two', 'TxEip2930Wire': IN + 'the same two', 'TxEip4844Wire': IN + 'the same two',
            'TxEip7702Wire': IN + 'the same two', 'SignedAuthorizationWire': IN + 'TxEip7702Wire',
            'ReceiptWire': 'reviewed row; ' + IN + 'EvmArchiveBlock of storage and SystemTxWire', 'SystemTxWire': 'reviewed row; ' + IN + 'EvmArchiveBlock of storage',
            'ReadPrecompileInput': 'reviewed row; ' + IN + 'EvmArchiveBlock of storage', 'ReadPrecompileResult': 'reviewed row; ' + IN + 'EvmArchiveBlock of storage',
        },
        'shared': {'EvmEscrowLimits': 'action-wire by T3 (types.tsv of RE-001-node115-ownership-rules)', 'EvmArchiveBlock': 'storage, by a reviewed row',
                   'EvmContract': 'assets, by T2', 'LtHash': 'abci, by a split row; l1/src/evm/hash.rs works on one', 'LtHashes': 'abci, by a split row'},
        'names': [r'hyper_evm', r'evm_state\w*', r'l1_to_evm\w*', r'evm_db\w*'],
    },
}
# Files whose small functions are inlined everywhere: a Location in them says nothing about the function that holds it.
UTILITY = r'(?:base/|global_constants/|l1/src/qtys/|l1/src/asset/|l1/src/wire_qty|l1/src/utils)'
