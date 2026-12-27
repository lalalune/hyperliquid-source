"""What belongs to risk, stated by scope (docs/COMPONENTS.md, issue #3916, research/components.json). Same form as the lists of the staking, vaults and
bridge inventories; rules.py is their file, unchanged.

files    source files of the component, as they occur in panic Locations
roots    types that type-owners.tsv gives to risk, as corrected by types.tsv of the ownership rules (RawMarginTable, RawMarginTier and ScalarUpdates are
         action-wire there, MarginMode is assets)
names    literal names that only this component has (a name also found in a function with evidence for something else is dropped)
shared   type names with several owners: leads
"""
# The table row has only the basis `split`, so the owner is probable (rule T4) and a row that rests on these alone is not strong.
PROBABLE = {'FundingTracker', 'MidToSpotOracleEmaTracker', 'OracleUpdates', 'ReferenceOracleConfig', 'ReferenceOracleConfigChange', 'ReferenceOracleConfigs', 'ReferenceOracleKey'}
# Types whose table row says risk and that the type steps of the ownership rules give away: types.tsv (RawMarginTable, RawMarginTier, ScalarUpdates, MarginMode), and
# two records that only OpenOrderTracker of orderbook holds (owner move of RE-006-i3915-orderbook-ownership-inventory; the orderbook list counts them).
HELD = {'PerpData': ('orderbook', 'probable', 'held by OpenOrderTracker only'), 'UserData': ('orderbook', 'probable', 'held by OpenOrderTracker only')}
FILE, TABLE = 'own source file', 'reviewed row of type-owners.tsv'
SPEC = {
    'risk': {
        'issue': 3916,
        'files': ['l1/src/clearinghouse/', 'l1/src/spot_clearinghouse/'],
        'roots': {t: FILE for t in 'Clearinghouse MarginTableSerde Oracle OracleKind Position PositionMap ReferenceOracle SpotClearinghouse'.split()}
        | {t: TABLE for t in ('BackstopLiquidator BackstopLiquidatorTokenParams BoleToken CumFunding Hip3BackstopLiquidatorMode Hip3CrossMarginTradingMode Leverage LiquidationCounters '
                              'MarginTableId MarginTierSerde MaxLeverage OracleKindMap OraclePx OracleSnapshot OracleUpdatesLabel OutcomeDeployer PortfolioMarginReturns PxEmaTracker '
                              'RawLeverage ReferenceOracleMode ReferenceOracleScalar UserBalance').split()}
        | {t: 'row of type-owners.tsv with the basis split' for t in PROBABLE},
        'shared': {'UserState': 'six types have this name; the one with 6 fields is in Clearinghouse', 'UserStates': 'the type with 6 fields is the field user_states of Clearinghouse',
                   'UserStateSerde': 'only the expecting text is known', 'MarginMode': 'assets by the published type steps'},
        'names': [r'user_states', r'spot_dusting_opted_out_users', r'token_to_pending_evm_contract', r'evm_transfer_escrows', r'token_fees_collected', r'perp_to_funding_\w+', r'err_dur_guard',
                  r'users_with_positions', r'check_all_users_for_liquidatables', r'asset_to_oi_szi', r'maintenance_deduction', r'perp_to_position'],
    },
}
# Files whose small functions are inlined everywhere: a Location in them says nothing about the function that holds it.
UTILITY = r'(?:base/|global_constants/|l1/src/qtys/|l1/src/asset/|l1/src/wire_qty|l1/src/utils)'
