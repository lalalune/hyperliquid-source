"""What belongs to vaults, stated by scope (docs/COMPONENTS.md, issue #3925, the closure of vaults). Same form as the lists of the fees, bridge,
action-wire and transport inventories; rules.py and features.py are their files, unchanged; scan.py is the version of the assets inventory with one-letter
names added (see README.md).

files    source files of the component, as they occur in panic Locations. l1/src/exchange/impl_vault.rs is a file of exchange, and
         l1/src/action/vault_transfer.rs one of action-wire: the path decides, as in RE-001-node115-function-owners
roots    types whose module, name or only container puts them in the component
names    literal names that only this component has (a name also found in a function with evidence for something else is dropped)
shared   types that sit in the component and also in another container: leads
"""
SPEC = {
    'vaults': {
        'issue': 3925,
        'files': ['l1/src/vault/', 'l1/src/sub_account.rs'],
        'roots': {'Vault': 'l1/src/vault/mod.rs', 'SubAccount': 'l1/src/sub_account.rs', 'SubAccountTracker': 'l1/src/sub_account.rs, by name and by its map of SubAccount',
                  'Ownership': 'share of a user in a Vault; decoded only inside the user state of a Vault', 'ParentVaultState': 'name; field pvs of a Vault holder',
                  'VaultRelationship': 'name; field of Vault', 'VaultSpotMode': 'name; field of Vault'},
        'shared': {'VoteGlobalVaultModification': 'type-owners.tsv gives it to action-wire: read only inside VoteGlobalAction. It holds a VaultSpotMode',
                   'UserState': 'types with 2, 4 and 6 fields have this name; inventory.py takes the one with 4, which holds an Ownership',
                   'Time': 'base/src/time.rs; a Vault holds a Time'},
        'names': [r'leader_commission', r'lockup_duration', r'user_states', r'childAddresses', r'NormalChild', r'allow_deposits', r'vault_user',
                  r'sub_account_user\w*', r'\w*always_close\w*', r'vault_equity', r'parent_vault\w*', r'\w*sub_accounts?\w*', r'VaultSpotMode', r'pnl_history\w*'],
    },
}
# Files whose small functions are inlined everywhere: a Location in them says nothing about the function that holds it.
UTILITY = r'(?:base/|global_constants/|l1/src/qtys/|l1/src/asset/|l1/src/wire_qty|l1/src/utils)'
