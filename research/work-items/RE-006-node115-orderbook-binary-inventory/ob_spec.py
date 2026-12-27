"""What belongs to orderbook (issue #3915) and by which sign. The rules R1 to R7 are those of RE-001-node115-ownership-rules/rules.md.

FILES    own source files. Lines of TRAVEL are also inlined into code of other components: alone they prove nothing (travelling-lines.tsv).
TYPES    owner table of RE-001-node115-function-owners, corrected by types.tsv of the rules, then by OVERRIDE. All else follows from the tables.
LONG     field or variant names that together belong to one type. A body that stores or compares all of them is its reader or writer (R1).
LETTERS  exact sets of one-letter names. Many types have such names, so a set counts only if every named user of the function names types of
         orderbook, and it is probable at most.
"""
FILES = ('l1/src/book/', 'l1/src/slab/')
TRAVEL = {('l1/src/book/book/impl_insert_order.rs', 537), ('l1/src/book/level.rs', 32), ('l1/src/books.rs', 14), ('l1/src/books.rs', 19)}
UTILITY = r'(?:base/|global_constants/|l1/src/qtys/|l1/src/asset/|l1/src/wire_qty|l1/src/utils)'
# Landed function lists of other components: name, table under research/work-items, column and value that mark a counted row.
LISTS = [
    ('action-wire', 'RE-010-node115-action-wire-binary-inventory/action-wire.tsv', 'counted', 'yes'), ('fees', 'RE-004-node115-fees-binary-inventory/fees.tsv', 'counted', 'yes'),
    ('bridge', 'RE-011-i3917-bridge-identity-closure/functions.tsv', '', ''), ('transport', 'RE-012-i3911-transport-binary-inventory/transport.tsv', 'counted', 'yes'),
    ('vaults', 'RE-001-node115-vaults-binary-inventory/inventory.tsv', 'decision', 'vaults'), ('staking', 'RE-001-node115-staking-binary-inventory/inventory.tsv', 'decision', 'staking'),
    ('assets', 'RE-001-node115-assets-binary-inventory/inventory.tsv', 'decision', 'assets'), ('foundation', 'RE-001-node115-foundation-binary-inventory/inventory.tsv', 'decision', 'foundation'),
    ('l1-shared', 'RE-001-node115-l1-shared-binary-inventory/inventory.tsv', 'decision', 'owned'),
    # These keep one unwind row per function that they count.
    ('action-dispatch', 'RE-010-node115-action-dispatch-binary-inventory/unwind.tsv', '', ''), ('evm', 'RE-011-node115-evm-binary-inventory/unwind.tsv', '', ''),
    ('node-runtime', 'RE-012-node115-node-runtime-binary-inventory/unwind.tsv', '', ''), ('abci', 'RE-009-node115-abci-binary-inventory/unwind.tsv', '', ''),
    ('exchange', 'RE-010-node115-exchange-binary-inventory/unwind.tsv', '', ''), ('consensus', 'RE-008-node115-consensus-binary-inventory/unwind.tsv', '', ''),
    ('evm-rpc', 'RE-011-node115-evm-rpc-binary-inventory/unwind.tsv', '', ''),
]
OVERRIDE = {
    'OrderWireSerde': ('orderbook', 'probable', 'decision 5 of 2026-12-25: T3 (action-wire) does not beat a reviewed table row; what the action-wire list counts stays there'),
    'PerpData': ('orderbook', 'probable', 'RE-006-i3915-orderbook-ownership-inventory, owner move of run 11: held by OpenOrderTracker'),
    'UserData': ('orderbook', 'probable', 'RE-006-i3915-orderbook-ownership-inventory, owner move of run 11: held by OpenOrderTracker'),
}
# Wire forms that only actions hold (T3 against a reviewed row), and types whose table row has a weak basis.
PROBABLE = {'Cancel', 'ModifyWire', 'TwapWireSerde', 'TriggerWireSerde', 'TwapDetailsWire', 'TwapTriggerWire', 'PriorityKey', 'PriorityDequeEntry', 'CloidTracker', 'UserCloidTracker',
            'TwapHeapKey', 'SubBuilder'}
# Short Debug bodies that the name search misses: (type, texts that all are reached by address, largest body). Found by the review of the list.
SHOWN = [('SideMap', (b'\x0fSideMap(Bid => ',), 80), ('Side', (b'Bid', b'Ask'), 48)]
# Leads whose whole body is drop glue (R2): only the pointer comes in and only release code is called. ob_checks.py proves it from the body.
GLUE = {0x5a3e1d0: 'drop glue by the body', 0x5a40ae0: 'drop glue by the body'}
LONG = [
    ('Book', 'halfs oid_to_key cloid_tracker'), ('Book', 'halfs oid_to_key last_trade_px'), ('book user state', 'book_order_keys untriggered_orders reduce_only_oids'),
    ('TwapTracker', 'running_heap user_to_id_to_state user_to_id_to_waiting'), ('TwapHeapKey', 'next_slice_time twap_id user'), ('UserCloidTracker', 'oid_to_cloid cloid_to_oid'),
    ('CloidTracker', 'user_trackers'), ('OpenOrderTracker', 'user_to_data'), ('Level', 'last_key priority_key_to_order_key priority_deque'), ('BookOrder', 'next_key is_position_tpsl resting_sz orig_sz'),
    ('Tif', 'Alo Ioc Gtc FrontendMarket LiquidationMarket'), ('Grouping', 'normalTpsl positionTpsl'), ('OrderDescription', 'takeProfitLimit takeProfitMarket closeForVaultWithdrawal'),
    ('OrderDescription', 'TakeProfitLimit TakeProfitMarket CloseForVaultWithdrawal'), ('OrderWireSerde', 'isBuy limitPx reduceOnly orderType'), ('TwapWireSerde', 'isBuy reduceOnly minutes randomize'),
    ('OrderTypeWire', 'limit trigger'), ('Trigger', 'isMarket triggerPx tpsl'), ('Relationships', 'children parent sibling'), ('Retracement', 'Pct Px'), ('order with priority', 'dbOrder priorityRate'),
    ('open order row', 'coin limitPx oid origSz orderType'),
]
LETTERS = [
    ('book user state', 'b r U u'), ('BookUserState wire form', 'U b r u'), ('BookOrderKey list of the slab', 'e l n'), ('UntriggeredOrder', 's t'), ('Slab entry', 'o v'), ('Slab entry', 'o'), ('TriggerOrder', 'c t'),
    ('TriggerOrder', 'c m p s t'), ('PriorityKey', 'o r'), ('TwapState', 'e n t u'), ('TwapState', 'T a p t u'), ('TwapState', 'S e n s t u'), ('TwapState', 'E S e n s t u'), ('TwapState', 'T s t u'),
    ('TwapSchedule', 'R a r s z'), ('TwapSchedule', 'R a d r s z'), ('UserCloidTracker', 'c o'), ('Level', 'f l n p q s'), ('Level', 'f l n p q s z'), ('Level', 'f l p q s z'), ('Half', 'l'), ('Trigger', 'm p t'),
    ('TwapTrigger', 'a p'), ('TrailingStopOrder', 'a b c r'), ('OrderCore', 'R S b c d l r s t'), ('OrderCore', 'S l r s t'), ('PriorityDequeEntry', 'k t'), ('Relationships', 'c p s'), ('PerpData', 'P l n p s'),
    ('PerpData', 'P S l n p s'), ('UserData', 'a e'), ('BookOrder', 'O P n p r t u'), ('BookOrder', 'O P n p r u'), ('BookOrder', 'O P n o p r t u'), ('BookOrder', 'O n p r u'), ('BookOrder', 'O P c n o p r t u'),
]
