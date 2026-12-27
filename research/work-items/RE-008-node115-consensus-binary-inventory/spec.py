"""What belongs to consensus, stated by scope (docs/COMPONENTS.md, issue #3926, research/components.json: node/consensus/*). Same form as the lists of
the other binary inventories; rules.py and features.py are their files, unchanged.

files    source files of the component, as they occur in panic Locations
roots    types with a derive text that belong to consensus by RE-001-node115-function-owners/type-owners.tsv and the ownership rules
others   types that main files under consensus, whose owner under the rules (T1 to T4) is another component: owner, strength, step
names    literal names that only this component has
shared   leads
"""
PROBABLE = set()
SPEC = {
    'consensus': {
        'issue': 3926,
        'files': ['node/src/consensus/'],
        'roots': {
            'ColdHardVoter': 'type-owners.tsv: reviewed', 'HeartbeatJailingConfig': 'type-owners.tsv: reviewed', 'L1Hash': 'type-owners.tsv: reviewed',
            'SignatureTracker': 'type-owners.tsv: file node/src/consensus/signature_tracker.rs', 'Validator': 'type-owners.tsv: path node::consensus::validator::Validator',
            'ValidatorConfig': 'type-owners.tsv: reviewed',
        },
        'shared': {},
        'names': [r'latency_ema_jail_threshold', r'heartbeat_jailing_config', r'high_qc_round', r'committed_round', r'certified_parent_round', r'grandchild_qc', r'higher_qc',
                  r'validator_to_last_heard_round', r'horizon_margin', r'n_queries_beyond_horizon', r'consensus_override_fraction', r'validator_latency_ema',
                  r'signed_action_bundles', r'last_block_hash', r'until_block_hash', r'round_to_jailed_validators', r'validator_to_attested_round', r'CertifiedTwoChain'],
    },
}
# type -> (owner, strength, step). Each step is that of rules.md; the holders are those of the readers in the binary (rules.containers).
OTHERS = {
    'MakeQuorumState': ('abci', 'probable', 'T3: held by HashSignatureTracker (l1/src/abci/hash_signature_tracker.rs) only; type-owners.tsv says abci too'),
    'HashHardQuorum': ('abci', 'probable', 'T3: held by HashSignatureTracker (l1/src/abci/hash_signature_tracker.rs) only; type-owners.tsv says abci too'),
    'GossipPriorityGasAuction': ('exchange', 'probable', 'T3, types.tsv of the rules: held by PriorityTracker only'),
    'Mempool': ('evm', 'probable', 'T3: held by BuildBlockContext, that by HyperEvm; type-owners.tsv says evm too'),
    'BuildBlockContext': ('evm', 'probable', 'T3: held by HyperEvm only; type-owners.tsv says evm too'),
    'SignatureTrackerName': ('action-wire', 'probable', 'T3, types.tsv of the rules: held by VoteGlobalAction only'),
    'Hardfork': ('node-runtime', 'probable', 'T4: type-owners.tsv, basis split. T3 says l1-shared (Context holds it); rules.md leaves that contradiction open'),
}
UTILITY = r'(?:base/|global_constants/|l1/src/qtys/|l1/src/asset/|l1/src/wire_qty|l1/src/utils)'
