"""What belongs to assets, stated by scope (issue #3908, research/components.json, the closure of assets). Same form as the lists of the staking,
bridge and vaults inventories; the rules are in inventory.py.

FILES    source files of the component, as they occur in panic Locations. Their lines are inlined into every component, so a Location alone proves nothing.
OWN_LINE lines of these files that only one function of the binary holds: that function is the method around the line
TYPES    types of the component, with the basis in RE-001-node115-function-owners/type-owners.tsv
PRIV     private integer types behind the quantities; the macro that makes them writes these names into format strings
KEYS     field names that the readers and writers of one type use together
RUNS     parts of .text where the methods and derived code of perp_meta.rs, spot_meta.rs and qtys stand together. Functions of one code unit stand in the order
         of their mangled names (RE-001-node115-open-lead-rulings: 118 of 121 right in a hold-out test), so a run is an inference
"""
import re

ME = 'assets'
FILES = ('l1/src/asset/', 'l1/src/qtys/', 'l1/src/perp_meta.rs', 'l1/src/spot_meta.rs', 'l1/src/wire_qty.rs')
OWN_LINE = {('l1/src/perp_meta.rs', 247), ('l1/src/spot_meta.rs', 1074), ('l1/src/wire_qty.rs', 29)}
NAME = 'reviewed in the type table; '
TYPES = {
    'PerpMeta': 'file l1/src/perp_meta.rs', 'SpotMeta': 'file l1/src/spot_meta.rs', 'Pdi': 'file l1/src/asset/pdi.rs',
    'PerpAssetInfo': NAME + 'read only inside PerpMeta', 'SpotInfo': NAME + 'read only inside SpotMeta', 'TokenInfo': NAME + 'read only inside SpotMeta',
    'TokenInfos': NAME + 'field token_infos of SpotMeta', 'Aqav2TokenInfo': NAME + 'read only inside SpotMeta',
    'TokenSpec': NAME + 'spec of TokenInfo; actions carry one too', 'TokenGenesis': NAME + 'genesis of a spot token', 'QuoteTokenStatus': NAME + 'status of a quote token',
    'EvmContract': 'type table: evm, reviewed. Counted here: it is the field evm_contract of TokenInfo, its writers stand in all three runs of spot_meta.rs between those of '
                   'TokenSpec and Aqav2TokenInfo, and main has it under assets',
    'RegisterAssetRequest': NAME + 'metadata of a new perp asset', 'RegisterAssetRequest2': NAME + 'metadata of a new perp asset',
    'PerpCoin': 'split in the type table, owner assets; name of a perp asset', 'AssetWire': NAME + 'l1/src/asset by name',
    'Side': NAME + 'A or B', 'SideMap': NAME + 'a pair by Side', 'Perp': NAME + 'marker of a quantity', 'Spot': NAME + 'marker of a quantity',
    'Token': NAME + 'token number', 'TokenId': NAME + '16 bytes', 'TokenName': NAME + 'name in TokenSpec', 'Boms': NAME + 'quantity',
    **{t: NAME + 'quantity of l1/src/qtys' for t in ('Px', 'Sz', 'Szi', 'Ntl', 'Ntli', 'Wei', 'UsdcNtl', 'UsdcNtli', 'UsdcPx', 'UsdcRoughNtli', 'UsdcBigSpotNtl', 'UsdcNtlScaleSerde')},
}
QUANTITY = {'Px', 'Sz', 'Szi', 'Ntl', 'Ntli', 'Wei', 'UsdcNtl', 'UsdcNtli', 'UsdcPx', 'Perp', 'Spot', 'Token'}
PRIV = ('PxPriv', 'SzPriv', 'SziPriv', 'NtlPriv', 'NtliPriv', 'BigNtlPriv', 'WeiPriv')
KEYS = [(t, k.split()) for t, k in (
    ('PerpMeta', 'universe marginTableIdToMarginTable'), ('SpotMeta', 'spot_infos token_infos'), ('SpotInfo', 'tokens deploy_time'),
    ('TokenInfo', 'deployer spec deploy_time'), ('TokenInfo', 'evm_contract full_name'), ('PerpAssetInfo', 'szDecimals name marginTableId'), ('TokenSpec', 'name szDecimals weiDecimals'),
    ('RegisterAssetRequest', 'coin szDecimals oraclePx marginTableId'), ('EvmContract', 'evm_extra_wei_decimals'),
    ('TokenGenesis', 'existing_token_balances blacklist_users'), ('Aqav2TokenInfo', 'tes trs tea erc'))]
FIELDS = set('spot_infos token_infos token_id_to_token canonical_token_ids token_name_to_canonical_deployer token_to_first_time_enabled_as_quote ta2 '  # SpotMeta
             'deployer spec spots deploy_time deploy_gas_wei deploy_gas_token max_supply seeded_usdc non_circulating_users evm_contract full_name annotation '
             'frozen_users deployer_trading_fee_share is_canonical'.split())  # TokenInfo
RUNS = [  # first and last function
    (0x3c40400, 0x3c4b280, 'writers of PerpMeta to TokenSpec::wei_per_sz; holds the only functions with perp_meta.rs:247 and spot_meta.rs:1074'),
    (0x2923f90, 0x2929cf0, 'writers of PerpMeta to Aqav2TokenInfo, first unit'), (0x5a26740, 0x5a2b9f0, 'the same writers, third unit'),
    (0x3d19800, 0x3d1a320, 'PerpMeta, then SpotMeta methods'), (0x2891af0, 0x2892150, 'price reading and price steps'), (0x5a00b00, 0x5a01310, 'the same, third unit'),
    (0x3be28a0, 0x3be2a50, 'the same, second unit'), (0x46aa2e0, 0x46aae30, 'spot_meta.rs, asset names and numbers'), (0x46c7f50, 0x46c8670, 'spot token prices'),
    (0x434f580, 0x434f910, 'conversions between sz, wei and notional'), (0x50be9e0, 0x50bebc0, 'px_to_f64 and sz_to_f64'), (0x593d7e0, 0x593da30, 'px_from_wire and sz_from_wire'),
    (0x46a69d0, 0x46a6b50, 'scales of notional'), (0x22f5c80, 0x22f5de0, 'dual_px_to_f64'), (0x50e9be0, 0x50ea210, 'dual_px_to_f64 and scaled records'), (0x269d520, 0x269d6a0, 'five digits and sz_to_f64'),
]
# Variant texts of enums that stand in the runs and that the type table gives to risk, exchange or dex-registry (MarginMode, the switches of spot and dex)
OTHER_ENUMS = {'noCross', 'strictIsolated', 'Isolated', 'disabled', 'blocked', 'bled', 'Disabled', 'Enabled'}
# Types of other components that the packets of assets windows name in their labels
LABEL_TYPE = re.compile(r'(?:for (?:the )?|l1::\w+::|assets: )(?:\w+::)*(UserBalance|UserTokenLegState|ReserveLegState|OraclePx|ReferenceOracleKey|ReferenceOracleConfig|OracleKindMap|'
                        r'MarginTier|GasAuction|PerpFundingConfig|OracleUpdates|GrowthMode)')
JSON_KEY = (55, 201)  # bytes of the compact and the pretty JSON instance
NOT_GENERIC = {0x2421210, 0x2427190}  # a row constructor and a collector between the instances, read by hand
LIBRARY = [  # parts of .text that hold instances of sysroot generics (their registered neighbours are such instances)
    (0x22b0000, 0x2460000, 'iterator and Vec code of core and alloc'), (0x37bf000, 0x37c3000, 'Iterator::fold'), (0x3d6c000, 0x3dd0000, 'Vec::from_iter and collect'),
    (0x5ac8000, 0x5ad0000, 'iterator code'), (0x5b68000, 0x5b9f000, 'Vec::from_iter and collect'),
]
