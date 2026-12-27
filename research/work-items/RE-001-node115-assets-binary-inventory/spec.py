"""What belongs to assets, stated by scope (issue #3908, research/components.json, the closure of assets). Same form as the lists of the staking,
bridge and vaults inventories; the rules are in inventory.py.

FILES       source files of the component, as they occur in panic Locations. Most of their lines travel into other code (travelling-lines.tsv of the rules)
TYPES       types of the component; type-owners.tsv of RE-001-node115-function-owners must give each of them to assets
PEER_TYPES  types that the rules give to another component although type-owners.tsv still says assets
HELD        types that the type table does not know and that only a type of assets holds
PRIV        private integer types behind the quantities; the macro that makes them writes these names into format strings
KEYS        field or variant names that the readers and writers of one type use together; !name must be absent
PEER_KEYS   the same for the types of PEER_TYPES and for types of other components whose writers stand beside those of assets
RUNS        parts of .text where the methods and derived code of perp_meta.rs, spot_meta.rs and qtys stand together. Place is a lead, never an owner
"""
ME = 'assets'
FILES = ('l1/src/asset/', 'l1/src/qtys/', 'l1/src/perp_meta.rs', 'l1/src/spot_meta.rs', 'l1/src/wire_qty.rs')
NAME = 'reviewed in the type table; '
TYPES = {
    'PerpMeta': 'file l1/src/perp_meta.rs', 'SpotMeta': 'file l1/src/spot_meta.rs', 'Pdi': 'file l1/src/asset/pdi.rs',
    'PerpAssetInfo': NAME + 'read only inside PerpMeta', 'SpotInfo': NAME + 'read only inside SpotMeta', 'TokenInfo': NAME + 'read only inside SpotMeta',
    'TokenInfos': NAME + 'field token_infos of SpotMeta', 'Aqav2TokenInfo': NAME + 'read only inside SpotMeta',
    'TokenSpec': NAME + 'spec of TokenInfo; actions carry one too', 'TokenGenesis': NAME + 'genesis of a spot token', 'QuoteTokenStatus': NAME + 'status of a quote token',
    'EvmContract': NAME + 'field evm_contract of TokenInfo; its writers stand between those of TokenSpec and Aqav2TokenInfo',
    'PerpCoin': 'split in the type table, owner assets; name of a perp asset',
    'MarginMode': NAME + 'held by PerpAssetInfo and PerpCoin; its writers stand between writers of assets', 'GrowthMode': 'split in the type table, owner assets; its writers stand beside those of MarginMode',
    'Side': NAME + 'A or B', 'SideMap': NAME + 'a pair by Side', 'Perp': NAME + 'marker of a quantity', 'Spot': NAME + 'marker of a quantity',
    'Token': NAME + 'token number', 'TokenId': NAME + '16 bytes', 'TokenName': NAME + 'name in TokenSpec',
    **{t: NAME + 'quantity of l1/src/qtys' for t in ('Px', 'Sz', 'Szi', 'Ntl', 'Ntli', 'Wei', 'UsdcNtl', 'UsdcNtli', 'UsdcPx', 'UsdcRoughNtli', 'UsdcBigSpotNtl', 'UsdcNtlScaleSerde')},
}
QUANTITY = {'Px', 'Sz', 'Szi', 'Ntl', 'Ntli', 'Wei', 'UsdcNtl', 'UsdcNtli', 'UsdcPx', 'Perp', 'Spot', 'Token'}
PRIV = ('PxPriv', 'SzPriv', 'SziPriv', 'NtlPriv', 'NtliPriv', 'BigNtlPriv', 'WeiPriv')
KEYS = [(t, k.split()) for t, k in (
    ('PerpMeta', 'universe marginTableIdToMarginTable'), ('SpotMeta', 'spot_infos token_infos'), ('SpotMeta', 'token_infos canonical_tokens allow_duplicate_token_names'), ('SpotInfo', 'tokens deploy_time'), ('SpotInfo', 'deploy_time SideMap'),
    ('TokenInfo', 'deployer spec deploy_time'), ('TokenInfo', 'evm_contract full_name'), ('PerpAssetInfo', 'szDecimals name marginTableId'), ('PerpAssetInfo', 'name marginTableId marginMode'), ('TokenSpec', 'name szDecimals weiDecimals'),
    ('EvmContract', 'evm_extra_wei_decimals'), ('MarginMode', 'noCross strictIsolated !enab !noCros !marginMode !marginTableId'), ('GrowthMode', 'enabled blocked disabled !gm'), ('Side', 'A Ask B Bid'),
    ('TokenGenesis', 'existing_token_balances blacklist_users'), ('Aqav2TokenInfo', 'tes trs tea erc'))]
PEER_TYPES = {t: ('action-wire', 'probable') for t in ('RegisterAssetRequest', 'RegisterAssetRequest2', 'AssetWire')}  # step T3 of the rules: every holder is an action
PEER_TYPES |= {t: ('fees', 'probable') for t in ('UserTokenState', 'Boms')}  # agreed with the peer session on 2026-12-25; only FeeTracker and StakeDiscount hold Boms
HELD = {'Aqav2DayHistory': 'the only field of this kind is h of Aqav2TokenInfo; probable by step T3 of the rules'}  # not in the type table
PEER_KEYS = [('RegisterAssetRequest', 'coin oraclePx marginTableId'.split())]
AGREED = '''0x1c29280 0x2022c50 0x20f1290 0x25132f0 0x2689110 0x292c810 0x2d3b990 0x33c52f0 0x38abeb0 0x39c76e0 0x3a72c40 0x3c4d4d0 0x45274a0 0x4d7e440 0x4fecdb0 0x5739240 0x58d5ff0 0x5a2f310'''.split()  # moves of moves.tsv that the peer session confirmed on 2026-12-25 and lands itself
RUNS = [  # first and last function
    (0x3c40400, 0x3c4b280, 'writers of PerpMeta to TokenSpec::wei_per_sz; holds the only functions with perp_meta.rs:247 and spot_meta.rs:1074'),
    (0x2923f90, 0x2929cf0, 'writers of PerpMeta to Aqav2TokenInfo, first unit'), (0x5a26740, 0x5a2b9f0, 'the same writers, third unit'),
    (0x3d19800, 0x3d1a320, 'PerpMeta, then SpotMeta methods'), (0x2891af0, 0x2892150, 'price reading and price steps'), (0x5a00b00, 0x5a01310, 'the same, third unit'),
    (0x3be28a0, 0x3be2a50, 'the same, second unit'), (0x46aa2e0, 0x46aae30, 'spot_meta.rs, asset names and numbers'), (0x46c7f50, 0x46c8670, 'spot token prices'),
    (0x434f580, 0x434f910, 'conversions between sz, wei and notional'), (0x50be9e0, 0x50bebc0, 'px_to_f64 and sz_to_f64'), (0x593d7e0, 0x593da30, 'px_from_wire and sz_from_wire'),
    (0x46a69d0, 0x46a6b50, 'scales of notional'), (0x22f5c80, 0x22f5de0, 'dual_px_to_f64'), (0x50e9be0, 0x50ea210, 'dual_px_to_f64 and scaled records'), (0x269d520, 0x269d6a0, 'five digits and sz_to_f64'),
]
