"""What belongs to staking, stated by scope (docs/COMPONENTS.md, issue #3928, the closure of staking). Same form as the lists of the fees, bridge,
action-wire, transport and vaults inventories; rules.py is their file, unchanged.

files    source files of the component, as they occur in panic Locations. l1/src/exchange/stake_requirement.rs is a file of exchange, and
         l1/src/action/* of action-wire: the path decides, as in RE-001-node115-function-owners
roots    types whose module, name or only container puts them in the component
names    literal names that only this component has (a name also found in a function with evidence for something else is dropped)
shared   types that sit in the component and also in another container: leads
"""
# Types whose owner is only probable: type-owners.tsv has them by their holder or by a split (T3), so a row that rests on them alone is not strong.
PROBABLE = {'ActionTracker', 'PendingWithdrawals', 'TotalWithdrawal', 'RetiredSigner'}
IN = 'read only inside '
SPEC = {
    'staking': {
        'issue': 3928,
        'files': ['l1/src/staking.rs', 'l1/src/c_staking/'],
        'roots': {
            'CStaking': 'l1/src/c_staking, by name; field c_staking of Exchange',
            'CSigner': 'name; the signer of a CValidator in CStaking', 'CValidator': 'name; key of the maps of CStaking',
            'CValidatorProfile': IN + 'CStaking (validator_to_profile) and the actions that carry one', 'CValidatorState': IN + 'CStaking (validator_to_state)',
            'CValidatorStake': IN + 'CValidatorStakes', 'CValidatorStakes': IN + 'CStaking (stakes)', 'CWithdrawal': IN + 'PendingWithdrawals (queue)',
            'PendingWithdrawals': IN + 'CStaking (pending_withdrawals); rulings of 2026-12-25 on the bridge claims',
            'TotalWithdrawal': IN + 'PendingWithdrawals (user_to_total_withdrawal); the same rulings',
            'Delegation': IN + 'Delegations', 'Delegations': IN + 'CStaking (delegations)', 'EpochDelegation': IN + 'the ValidatorState of an EpochState',
            'EpochState': IN + 'Staking (epoch_states)', 'EpochTracker': IN + 'CStaking (jailed_signers and its siblings)', 'EpochValues': IN + 'EpochTracker (epoch_values)',
            'Proposal': IN + 'CStaking (proposals)', 'ProposalCategory': 'field category of Proposal', 'Vote': 'field votes of Proposal', 'VoteChoice': 'field choice of Vote',
            'VoteWeight': 'field weight of Vote', 'RetiredSigner': IN + 'CStaking',
            'Staking': 'l1/src/staking.rs, by name', 'ValidatorState': 'the record of a validator in EpochState and in Delegations',
            'StakingLink': 'name; value of StakingLinkTracker', 'StakingLinkTracker': 'name; field staking_link_tracker of Exchange',
            'ValidatorL1VoteTracker': 'l1/src/staking.rs by its place in the code; field of Exchange', 'ActionTracker': IN + 'ValidatorL1VoteTracker (at2); ruling of 2026-12-25 on the action-wire claims',
            'L1VoteStakes': IN + 'ActionTracker (sta)', 'L1ValidatorStakes': IN + 'L1VoteStakes (vas)', 'VoteTracker': 'jailing votes; ' + IN + 'CStaking',
        },
        'shared': {'UserState': 'types with 2, 4 and 6 fields have this name and none of them is the one of CStaking (fields b and l)', 'Time': 'base/src/time.rs',
                   'UniqueKeyState': 'part of the signature trackers of l1-shared; CStaking holds one of them', 'RawSignatureTracker': 'l1-shared; field jvt of CStaking'},
        'names': [r'c_staking', r'signer_to_\w*', r'validator_to_\w*', r'user_to_delegations', r'delegator_to_\w*', r'stakes_decay_bucket_guard', r'\w*staked_rewards', r'jailed_\w*',
                  r'epoch_states', r'epoch_values', r'user_to_staking_link\d?', r'staking_link_tracker', r'user_to_total_withdrawal', r'last_epoch_round', r'delegations_\w*'],
    },
}
# Files whose small functions are inlined everywhere: a Location in them says nothing about the function that holds it.
UTILITY = r'(?:base/|global_constants/|l1/src/qtys/|l1/src/asset/|l1/src/wire_qty|l1/src/utils)'
