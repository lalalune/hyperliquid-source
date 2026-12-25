"""Scope of component l1-shared (issue #3914) for the inventory of node #115: files, types and keys, each with its reason.

FILES   research/components.json gives l1/* to l1-shared and every narrower l1 pattern to another component. Of the l1/src files in a panic
        Location of #115, these eight match no narrower pattern (--check recomputes the list).
ROOTS   types of the component. `file`: the type table (RE-001-node115-function-owners/type-owners.tsv) gives the source file;
        `path`, `reviewed`, `layer`: basis in that table.
HELD    types that #115 reads and writes only inside ROOTS. The type table has them elsewhere or not at all; they are counted apart.
KEYS    field names of one type. A function that holds all keys of a type is a derived reader or writer of it (see `holds` in the main script).
"""
UTILITY = r'(?:base/|global_constants/|l1/src/qtys/|l1/src/asset/|l1/src/wire_qty)'
FILES = {
    'l1/src/agent_tracker.rs': 'agents and their nonces', 'l1/src/bole/user_state.rs': 'the only file of l1/src/bole in a Location',
    'l1/src/chain_ext.rs': 'address sets per chain', 'l1/src/hyperliquidity.rs': 'market-making pool', 'l1/src/nonce_set.rs': 'nonce window',
    'l1/src/raw_signature_tracker.rs': 'signature votes', 'l1/src/simulate_panic.rs': 'inlined into the block application', 'l1/src/utils.rs': 'hashes, abi_decode',
}
ROOTS = {
    'AgentTracker': 'file l1/src/agent_tracker.rs', 'Hyperliquidity': 'file l1/src/hyperliquidity.rs', 'NonceSetDe': 'file l1/src/nonce_set.rs',
    'RawSignatureTracker': 'file l1/src/raw_signature_tracker.rs', 'NoVoter': 'path l1::hard_quorum_policy::NoVoter', 'Round': 'path l1::node_types::round::Round',
    'ConsensusTxHash': 'path l1::node_types::abci_block::ConsensusTxHash (RE-008-node115-consensus-owner-corrections)',
    'MainAgent': 'reviewed; held by AgentTracker', 'ExtraAgent': 'reviewed; held by AgentTracker', 'MultiSigTracker': 'reviewed',
    'MultiSigSigners': 'reviewed; held by MultiSigTracker', 'Context': 'reviewed; block context', 'Decibps': 'reviewed', 'FpDecimal': 'reviewed',
    'Nonce': 'reviewed', 'SystemNonce': 'reviewed', 'NRounds': 'reviewed; newtype over Round',
    'ValidatorHardPolicy': 'layer; held by RawSignatureTracker (field hsc), its writers are l1-shared on main',
}
HELD = {
    'UniqueKeyState': 'held by RawSignatureTracker only; its writers are l1-shared by RE-008-node115-consensus-owner-corrections; type table: foundation',
    'ValueState': 'held by UniqueKeyState only; its writers are l1-shared by the same packet; type table: foundation',
    'Range': 'held by Hyperliquidity only (field spot_to_range)', 'Point': 'held by Range only',
}
# Types that look like the component's but are not counted: see decisions.tsv
NOT_COUNTED = {
    'UserAndNonce': 'the type table says l1-shared; all readers are fields of the bridge state, so the owner is bridge',
    'MultiSigVecData': 'basis split between action-wire and l1-shared; two of its three functions are action-wire on main',
}
KEYS = {
    'UniqueKeyState': ('qst', 'vts'), 'ValueState': ('vks', 'hvs'), 'RawSignatureTracker': ('name', 'hsc'),
    'AgentTracker': ('user_to_main_agent', 'user_to_extra_agents', 'agent_to_user', 'address_to_nonce_set'),
    'Hyperliquidity': ('spot_to_range', 'ensure_order_bucket_guard'), 'MultiSigTracker': ('user_to_multi_sig_signers',),
    'MultiSigSigners': ('authorizedUsers', 'threshold'), 'Context': ('next_oid', 'next_lid', 'use_system_nonce'), 'Range': ('order_sz', 'points'),
}
