"""What belongs to dex-registry, stated by scope (docs/COMPONENTS.md, issue #3920). Same form as the lists of the staking, vaults, fees, bridge, action-wire and
transport inventories; rules.py is their file, unchanged.

files    source files of the component, as they occur in panic Locations. Lines that travel (travelling-lines.tsv of RE-001-node115-ownership-rules) are left out
         before any rule sees them; of l1/src/dex_registry only dex_registry.rs:37 stays
roots    types whose module, name or only container puts them in the component
names    literal names that only this component has (a name also found in a function with evidence for something else is dropped)
shared   types that sit in the component and also in another container: leads
"""
# Types whose owner is only probable: a split in type-owners.tsv, or a reviewed row that types.tsv of the ownership rules contradicts.
PROBABLE = {'Hip3BackstopLiquidatorParams', 'Hip3DeployerFee', 'Hip3StarSubDeployerVariant'}
TABLE = 'type-owners.tsv, reviewed'
SPEC = {
    'dex-registry': {
        'issue': 3920,
        'files': ['l1/src/dex_registry/'],
        'roots': {
            'PerpDex': 'l1/src/dex_registry/perp_dex.rs', 'PerpDexs': 'l1/src/dex_registry/perp_dex.rs', 'Clearinghouses': 'l1/src/dex_registry/clearinghouses.rs',
            'MainOrHip3': TABLE + '; field moh of a Clearinghouse', 'Hip3State': TABLE + '; field state of MainOrHip3', 'Hip3Limits': TABLE + '; field limits of MainOrHip3',
            'Hip3Schema': TABLE + '; field schema of MainOrHip3', 'Hip3StarState': TABLE + '; field ss of MainOrHip3', 'Hip3DeployerFeeState': TABLE + '; field df of MainOrHip3',
            'Hip3DeployerFee': TABLE + '; the rules see it held by risk types, not settled there', 'DexDisabledState': TABLE + '; field disabled_state of Hip3State',
            'Hip3Deployer': TABLE + '; field deployer of Hip3Schema', 'Hip3ApprovedUserState': TABLE, 'Hip3BackstopLiquidatorState': TABLE,
            'Hip3BackstopLiquidatorParams': 'type-owners.tsv, split', 'Hip3SubDeployerActionVariant': TABLE + ', T4 in types.tsv',
            'Hip3StarSubDeployerVariant': 'held only by Hip3SubDeployerActionVariant, as payload of its variant hip3Star (T3): its readers pass the name together with that array of eight variants', 'SubDeployers': TABLE + '; field sub_deployers of Hip3Schema',
        },
        'shared': {'DeployerState': 'held by OutcomeTracker only: exchange or assets (types.tsv); main has its readers under exchange', 'Time': 'base/src/time.rs',
                   'Hip3SchemaInput': 'type-owners.tsv, reviewed, says dex-registry; types.tsv says action-wire, probable (T3): not settled'},
        'names': [r'hip3_backstop_liquidator_state', r'asset_to_recent_oi', r'override_max_oi_per_second', r'reset_recent_oi_bucket_guard', r'assets_at_open_interest_cap',
                  r'n_reserve_deployments_used', r'total_oi_cap2', r'oi_sz_cap_per_perp', r'max_under_initial_margin_transfer_ntl2', r'perp_to_annotation'],
    },
}
# Types of other components that main has under dex-registry: name -> (owner, why).
FOREIGN = {
    'GrowthMode': ('assets', 'types.tsv of the ownership rules, T2'), 'RegisterAssetRequest2': ('action-wire', 'effects.tsv of the ownership rules, R1'),
    'Hip3DeployAction': ('action-wire', 'type-owners.tsv: payload of an Action'), 'RegisterAsset': ('action-wire', 'its only readers are those of RegisterAssetRequest and RegisterAssetRequest2'),
    'KeywordHint': ('exchange', 'the value of UnvalidatedKeywordToHint, reviewed; Template (exchange) holds it'),
    'UnvalidatedTemplateInstance': ('action-wire', 'type-owners.tsv: holder'), 'GasAuction': ('exchange', 'type-owners.tsv: split'), 'Annotation': ('exchange', 'type-owners.tsv, reviewed'),
    'BackstopLiquidatorTokenParams': ('risk', 'type-owners.tsv, reviewed'), 'GasAuctionStatus': ('info-api', 'camelCase record of an info answer'),
    'SpotDeployStates': ('info-api', 'camelCase record of an info answer'), 'UserPerpDexStates': ('info-api', 'camelCase record of an info answer'),
    'PerpDexInfo': ('info-api', 'camelCase record of an info answer'), 'PerpDexLimits': ('info-api', 'camelCase record of an info answer'),
    'BookOrderKey': ('orderbook', 'type-owners.tsv, reviewed'), 'PxEmaTracker': ('risk', 'type-owners.tsv, reviewed'),
}
# Names of Hip3Schema and the other state records: a serde serialize_field instance that writes one of them is library code (R2).
FIELDS = set('name full_name deployer oracle_updater fee_recipient asset_to_oi_cap sub_deployers limits schema state hip3_backstop_liquidator_state ss df fs gm lct l moh '
             'max_n_users_with_positions disabled_state deployer_trading_fee_share'.split())
# Files whose small functions are inlined everywhere: a Location in them says nothing about the function that holds it.
UTILITY = r'(?:base/|global_constants/|l1/src/qtys/|l1/src/asset/|l1/src/wire_qty|l1/src/utils)'
