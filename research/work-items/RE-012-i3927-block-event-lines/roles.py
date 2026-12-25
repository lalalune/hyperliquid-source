"""Typed call and data assignments for node #115 block events."""
import importlib.util
from pathlib import Path

from families import FAMILIES, PAIRED, PUTS, ROLLS

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BASE = HERE.parent / "RE-008-i3926-query-writers"
spec = importlib.util.spec_from_file_location("query_reference", BASE / "verify.py")
q = importlib.util.module_from_spec(spec)
spec.loader.exec_module(q)
p, r, elf, require = q.p, q.r, q.elf, q.require

ESC, RES, RAW = r.ESC, r.RES, q.RAW
SYNTAX, END = 0x64E0B08, 0x5B2C010
TAG, COIN, SIDE, TIME = 0x509A4C0, 0x506BEE0, 0x5084500, 0x5076270
VALUE, PX, OID, USER = 0x5077210, 0x507EFC0, 0x508B2C0, 0x506D150
FLAG, CLOID, HASH, QUANTITY = 0x5079CC0, 0x507EDC0, 0x5073B20, 0x5076700
FILL, BOOK, TWAP = 0x514C900, 0x51CB5C0, 0x5A0F610
ORDER, STATE, TIF, STATUS = 0x5196BC0, 0x5183020, 0x5192830, 0x5196F30
PANIC = [r.MSG, 0x64A1EA0, r.PANIC]
CLOSE = [0x91E3DC, END, SYNTAX, RES]
SMALL = [SYNTAX, RES, RES]

# Original key pointers, in the order visited by the typed serializers.
FIELDS = {
    a:[0x64DF480, b, r.FREE, r.FREE, r.DROP, r.FREE, q.LINE, q.R2, 0x64DF498, r.FREE, r.RESUME]
    for a,b in PUTS.items()
}
FIELDS[PAIRED] = [0x64DF480, q.HEX, ESC, FILL, r.FREE, r.FREE, r.DROP, r.FREE, q.LINE,
                  RES, RES, RES, RES, q.R2, 0x64DF498, r.FREE, r.RESUME]
for a,b in ROLLS.items():
    FIELDS[a] = [0x64E0F80, r.FREE, 0x64E0020, q.LINER, b, 0x64E0F88,
                 0x14C3950, 0x1533E80, q.E2, r.RESUME]


def sequence(item):
    return [ESC, item, item, RES]+PANIC+[RES]*6


for family in FAMILIES:
    event, one, batch = family.records
    left, right = family.entries
    for address, helper in ((one, left), (batch, right)):
        FIELDS[address] = [0x91FCA4, TIME, 0x91FAEB, TIME, 0x91FCAE, VALUE, 0x91FCBA, helper]+CLOSE
    if event == FILL:
        FIELDS[left] = [ESC, RAW, FILL]+PANIC+[RES]*9
        FIELDS[right] = [ESC, RAW, FILL, RAW, FILL]+[RES]*4+PANIC+[RES]*9
    else:
        FIELDS[left] = [ESC, event]+PANIC+[RES]*6
        FIELDS[right] = sequence(event)

FIELDS.update({
    0x51CB3E0: [0x459EC0, COIN, 0x45A034, SIDE, 0x459E8C, TIME, 0x91E41B, PX, 0x91E41D, PX,
                0x5209E50, 0x5209C10, 0x5209ED0]+CLOSE,
    FILL: [0x459EC0, COIN, 0x91E41B, PX, 0x91E41D, PX, 0x45A034, SIDE, 0x459E8C, VALUE,
           0x91E41F, PX, 0x91E42C, TAG, 0x91E42F, PX, 0x5209E50, 0x91E438, OID, 0x91E43B, FLAG,
           0x91E442, PX, 0x91E445, PX, 0x91E44F, VALUE, 0x91E452, CLOID, 0x5209A80, 0x5209E90,
           0x91E462, PX, 0x91E470, 0x5072C50, 0x91E477, 0x506ACD0, 0x91E47D, PX, 0x91E488, QUANTITY]+CLOSE,
    0x51CCFC0: [0x459FA4, USER, 0x91E438, OID, 0x459EC0, COIN, 0x45A034, SIDE,
                0x91E41B, PX, 0x5209A40]+CLOSE,
    0x51CCB60: [0x459E8C, TIME, 0x91FC23, 0x5069F60, 0x91FC2A, 0x5069B00, 0x91F283, 0x5068D10]+CLOSE,
    0x51CCE30: [0x459E8C, TIME, 0x459FA4, USER, 0x459EB4, 0x5090AA0, 0x91E470, 0x508B0E0,
                0x520A230, 0x520A270]+CLOSE,
    0x51CB290: [0x459E8C, TIME, 0x459EB4, HASH, 0x91FB18, 0x50724D0]+SMALL,
    0x51CCCC0: [0x91FC2F, 0x50983D0, 0x91FC3B, 0x508C6A0, 0x91FC49, 0x508C6A0,
                0x91FC57, 0x508C6A0, 0x520A0A0]+CLOSE,
    0x51CD2E0: [0x459FA4, USER, 0x91FC8E, 0x508E6E0, 0x91FC93, 0x50775F0, 0x91FC9E, 0x50979C0]+CLOSE,
    0x51CD160: [0x459FA4, USER, 0x91FC85, PX, 0x91E438, OID, 0x91FC23, 0x506ACD0, 0x91E452, CLOID]+CLOSE,
    STATE: [0x459EC0, COIN, 0x459FA4, USER, 0x45A034, SIDE, 0x91E41D, PX, 0x91F250, PX,
            0x91F25A, PX, 0x91E558, VALUE, 0x91E54D, FLAG, 0x91E55F, FLAG, 0x91E680, VALUE,
            0x5209B90, 0x91F265, QUANTITY]+CLOSE,
    ORDER: [0x459EC0, COIN, 0x45A034, SIDE, 0x91E580, PX, 0x91E41D, PX, 0x91E438, OID,
            0x91E680, VALUE, 0x456B20, TAG, 0x91F442, FLAG, 0x91F39C, PX, 0x520A2B0, 0x91F44B, FLAG,
            0x91E54D, FLAG, 0x91E588, TAG, 0x91F459, PX, 0x5209D20, 0x91E452, CLOID]+CLOSE,
    0x514C7B0: [0x91E401, 0x5072C50, 0x91E40F, PX, 0x91E415, 0x50A1580]+SMALL,
    0x51832D0: [0x91E41B, PX, 0x91F26B, FLAG]+SMALL,
    0x517FC80: [0x91EA11, 0x5084160, 0x91EA20, 0x5084160, 0x91EA31, 0x5084160]+SMALL,
    0x5934910: [0x937C85, USER, 0x937CFF, q.ROUND, 0x937C86, 0x506C380]+SMALL,
    0x59331A0: [0x937C85, USER, 0x937C86, q.ROUND]+SMALL,
    BOOK: [0x91FB47, ESC, 0x91F459, PX, 0x91FB4D, PX, 0x91FB38, ESC, 0x91E41D, PX,
           0x91FB3B, 0x50796A0, 0x91FB52, ESC]+[RES]*12+
          [0x91F947, 0x64A3ED0, r.PANIC, 0x91F947, 0x64A3EE8, r.PANIC, RES, RES],
    TWAP: [0x938DDC, 0x93A745, 0x93A75D, 0x458D28, 0x93A758, ESC, ESC, 0x93A74E, 0x93A76E, ESC]+[RES]*13,
    TIF: [0x91D278, 0x91E4F1, 0x91E508, 0x91E4F7, 0x91E4FA, 0x91E4F4, ESC]+[RES]*6,
    0x545EA10: [0x4594C0, 0x928D0D, ESC]+[RES]*3,
    0x57D3B20: [0x935EC9, 0x935EC5, ESC]+[RES]*3,
})

SHORT = {
    0x5209A40: ("raw_book_diff", 0x91FC78, 0x506EB70),
    0x5209A80: ("liquidation", 0x91E457, 0x5081BD0),
    0x5209B90: ("trigger", 0x91E596, 0x508A990),
    0x5209C10: ("trade_dir_override", 0x91FB1D, 0x5089750),
    0x5209D20: ("tif", 0x91E541, 0x506AF10),
    0x5209E50: ("hash", 0x459EB4, HASH),
    0x5209E90: ("fee_token", 0x458F48, COIN),
    0x5209ED0: ("side_info", 0x91FB2F, 0x5093590),
    0x520A0A0: ("oracle_pxs", 0x91FC6E, 0x5094B80),
    0x520A230: ("status", 0x91F283, 0x5073030),
    0x520A270: ("order", 0x91E643, 0x509F790),
    0x520A2B0: ("children", 0x459108, 0x5083480),
}
for a, (name, key, child) in SHORT.items():
    FIELDS[a] = [key, child, SYNTAX]
    q.DIRECT[a] = f"{len(name)}{name}"

SCALAR = {
    0x5068D10: TWAP, 0x5069B00: STATE, 0x506AF10: TIF, 0x506EB70: BOOK,
    USER: RAW, HASH: RAW, 0x5072C50: RAW, 0x5090AA0: RAW, CLOID: RAW,
    0x50724D0: 0x51CBC40, 0x5073030: STATUS, TIME: r.STAMP,
    PX: 0x57CDCF0, QUANTITY: 0x57CDCF0, 0x50775F0: 0x4E2D7F0,
    0x5081BD0: 0x514C7B0, SIDE: 0x57D3B20, 0x5089750: 0x5A25F90,
    0x508A990: 0x51832D0, 0x508B0E0: 0x5934910, 0x5094B80: 0x517FC80,
    0x50979C0: 0x4D89700, 0x509F790: ORDER, 0x50A1580: 0x545EA10,
    TAG: ESC, COIN: ESC,
}
OPTION = {0x506AF10, 0x5072C50, QUANTITY, CLOID, 0x5081BD0, 0x508A990, 0x508B0E0, 0x5090AA0}
for a, child in SCALAR.items():
    n = 6 if child == ESC else 5 if a in OPTION else 4
    FIELDS[a] = [ESC, child]+PANIC+[RES]*n
FIELDS[FLAG] = [ESC]+PANIC+[RES]*6
FIELDS[0x5093590] = [ESC, 0x51CD160, 0x51CD160]+PANIC+[RES]*7
FIELDS[0x506C380] = sequence(0x59331A0)
FIELDS[0x5083480] = sequence(ORDER)
DECIMAL = {
    r.DEC: (0x91B2FC, 0x64A1A08), q.DEC: (0x9254EA, 0x64A7FF0),
    0x595A3B0: (0x9382E7, 0x64B67E8), 0x5A5D450: (0x93AA22, 0x64B84B8),
    0x4DFE400: (0x91721D, 0x649CC78),
}
for a, (digits, loc) in DECIMAL.items():
    FIELDS[a] = [digits]*3+[loc, 0x64DF848, loc, 0x64DF520]
    q.LITERALS[digits] = p.DATA[r.DIGITS]
    q.LOCATIONS[loc] = (b"src/lib.rs", 224, 1)
    q.DIRECT[a] = q.DIRECT[r.DEC]
for a, number in ((0x5069F60, 0x5A5D450), (0x506ACD0, 0x5A5D450), (VALUE, r.DEC),
                  (0x50796A0, 0x595A3B0), (OID, 0x595A3B0), (0x508E6E0, 0x4DFE400), (q.ROUND, q.DEC)):
    FIELDS[a] = [ESC, number, r.COPY]+PANIC+[RES]*(6 if a in (0x506ACD0, 0x50796A0) else 5)

Q_HELPERS = (RAW, ESC, r.DROP, r.RES, q.GROW, q.LINE, q.R2, q.GROW2, q.E2)
FIELDS.update({a:q.GOALS[a] for a in Q_HELPERS})
FIELDS[END] = [r.COPY, RES]
FIELDS[0x4E2D7F0] = [0x64DFA60, 0x455D40, 0x64DFA68, 0x4EF75A0, ESC, RES, RES]
q.GOT.update({0x64DFA60:(0x6500098, "6detect5cache5CACHE"),
              0x64DFA68:(0x5CADD50, "21detect_and_initialize")})
q.DIRECT.update({END:"17extend_from_slice", 0x4EF75A0:"12encode_ssse3"})
q.LOCATIONS.update({0x64A3ED0:(b"src/ser.rs",747,42), 0x64A3EE8:(b"src/ser.rs",768,42)})
RECORD_NAMES = {
    0x51CB3E0:"Trade", FILL:"Fill", 0x51CCFC0:"Order", 0x51CCB60:"Twap",
    0x51CCE30:"OrderState", 0x51CB290:"BlockEvent", 0x51CCCC0:"Oracle", 0x51CD2E0:"EvmEvent",
    0x51CD160:"SideInfo", STATE:"TwapState", ORDER:"RecordedOrder", 0x514C7B0:"Liquidation",
    0x51832D0:"Trigger", 0x517FC80:"OraclePrices", 0x5934910:"Builder", 0x59331A0:"Share",
    BOOK:"BookDiff", TWAP:"TwapStatus", TIF:"DurationCode", STATUS:"Status",
    0x545EA10:"Method", 0x57D3B20:"Side", 0x4E2D7F0:"EvmHash",
    0x5A25F90:"TradeDirection", 0x57CDCF0:"Number", 0x4D89700:"ActionImage", 0x51CBC40:"LedgerUpdate",
    **{a:"Group" for family in FAMILIES for a in family.records[1:]},
}
q.DIRECT.update({a:"diag.."+name+"$" for a,name in RECORD_NAMES.items()})
q.DIRECT.update({a:"7records3put" for a in PUTS})
q.DIRECT.update({a:"15serialize_entry" for a in (*FIELDS, 0x5084160, 0x508C6A0, 0x50983D0)
                 if 0x5068000 <= a < 0x50A2000})

# Entries are (branch offset, literal address, literal) in tag order.
ORDER_TAGS = (
    (0x14, 0x459EC8, b"open"),
    (0x395, 0x91F2D1, b"filled"),
    (0x2DA, 0x4596E0, b"canceled"),
    (0x33A, 0x91F45F, b"triggered"),
    (0x1EA, 0x4595D8, b"rejected"),
    (0x450, 0x91F468, b"marginCanceled"),
    (0x4E0, 0x91F476, b"perpMaxPositionCanceled"),
    (0x36A, 0x91F48D, b"vaultWithdrawalCanceled"),
    (0x56B, 0x91F4A4, b"openInterestCapCanceled"),
    (0x24A, 0x91F4BB, b"selfTradeCanceled"),
    (0x53B, 0x91F4CC, b"reduceOnlyCanceled"),
    (0x1BA, 0x91F4DE, b"siblingFilledCanceled"),
    (0x21A, 0x452860, b"delistedCanceled"),
    (0x4B0, 0x91F4F3, b"liquidatedCanceled"),
    (0x15A, 0x91F505, b"outcomeSettledCanceled"),
    (0x30A, 0x91F51B, b"scheduledCancel"),
    (0x12A, 0x91F52A, b"internalCancel"),
    (0x3F5, 0x91F538, b"tickRejected"),
    (0x50B, 0x91F544, b"minTradeNtlRejected"),
    (0x673, 0x91F557, b"perpMarginRejected"),
    (0x425, 0x91F569, b"perpMaxPositionRejected"),
    (0x480, 0x91F580, b"reduceOnlyRejected"),
    (0x5F3, 0x451400, b"badAloPxRejected"),
    (0x6A0, 0x91F592, b"iocCancelRejected"),
    (0x2AA, 0x91F5A3, b"badTriggerPxRejected"),
    (0x27A, 0x91F5B7, b"marketOrderNoLiquidityRejected"),
    (0x760, 0x91F5D5, b"positionIncreaseAtOpenInterestCapRejected"),
    (0xCF, 0x91F5FE, b"positionFlipAtOpenInterestCapRejected"),
    (0x6D0, 0x91F623, b"tooAggressiveAtOpenInterestCapRejected"),
    (0x700, 0x91F649, b"openInterestIncreaseRejected"),
    (0x596, 0x91F665, b"insufficientSpotBalanceRejected"),
    (0x3C5, 0x91F684, b"oracleRejected"),
    (0x5C6, 0x91F692, b"outcomeSettledRejected"),
    (0x18A, 0x91F6A8, b"hip3CrossMarginReduceOnly"),
    (0xFF, 0x91F6C1, b"hip3CrossMarginDisabled"),
    (0x6F, 0x91F6D8, b"haltedRejected"),
    (0x9F, 0x91F6E6, b"tooManyOpenOrdersRejected"),
    (0x44, 0x91F6FF, b"invalidPriorityRejected"),
    (0x730, 0x91F716, b"priorityAloReduceOnlyRejected"),
    (0x620, 0x91F733, b"insufficientWeiCanceled"),
)
TABLES = {
    0x91D2CC: (STATUS, ORDER_TAGS),
    0x91D278: (TIF, (
        (0x14, 0x91E4F1, b"Alo"), (0xC4, 0x91E4F4, b"Ioc"), (0x6F, 0x91E4F7, b"Gtc"),
        (0x97, 0x91E4FA, b"FrontendMarket"), (0x3F, 0x91E508, b"LiquidationMarket"))),
    0x938DDC: (TWAP, (
        (0x31, 0x93A745, b"activated"), (0x19D, 0x93A74E, b"terminated"),
        (0x91, 0x458D28, b"finished"), (0xC1, 0x93A758, b"error"),
        (0x61, 0x93A75D, b"waitingForTrigger"), (0x1CA, 0x93A76E, b"stopped"))),
}
status_labels = [addr for _,addr,_ in sorted(ORDER_TAGS)]
FIELDS[STATUS] = [0x91D2CC, *status_labels[:34], ESC, *status_labels[34:]]+[RES]*41
for _, labels in TABLES.values():
    q.LITERALS.update({addr:label for _,addr,label in labels})
q.LITERALS.update({
    0x91FCA4:b"local_time", 0x91FAEB:b"block_time", 0x91FCAE:b"block_number", 0x91FCBA:b"events",
    0x459EC0:b"coin", 0x45A034:b"side", 0x459E8C:b"time", 0x91E41B:b"px", 0x91E41D:b"sz",
    0x91E41F:b"startPosition", 0x91E42C:b"dir", 0x91E42F:b"closedPnl", 0x91E438:b"oid",
    0x91E43B:b"crossed", 0x91E442:b"fee", 0x91E445:b"builderFee", 0x91E44F:b"tid",
    0x91E452:b"cloid", 0x91E462:b"feeTrialEscrow", 0x91E470:b"builder", 0x91E477:b"twapId",
    0x91E47D:b"deployerFee", 0x91E488:b"priorityGas", 0x91E3DC:b"}",
    0x459FA4:b"user", 0x91FC23:b"twap_id", 0x91FC2A:b"state", 0x91F283:b"status",
    0x459EB4:b"hash", 0x91FB18:b"inner", 0x91FC2F:b"update_class", 0x91FC3B:b"mark_px_inputs",
    0x91FC49:b"spot_px_inputs", 0x91FC57:b"external_perp_px_inputs", 0x91FC8E:b"nonce",
    0x91FC93:b"evm_tx_hash", 0x91FC9E:b"action", 0x91FC85:b"start_pos", 0x91F250:b"executedSz",
    0x91F25A:b"executedNtl", 0x91E558:b"minutes", 0x91E54D:b"reduceOnly", 0x91E55F:b"randomize",
    0x91E680:b"timestamp", 0x91F265:b"stopPx", 0x91E580:b"limitPx", 0x456B20:b"triggerCondition",
    0x91F442:b"isTrigger", 0x91F39C:b"triggerPx", 0x91F44B:b"isPositionTpsl", 0x91E588:b"orderType",
    0x91F459:b"origSz", 0x91E401:b"liquidatedUser", 0x91E40F:b"markPx", 0x91E415:b"method",
    0x91F26B:b"above", 0x91EA11:b"coin_to_mark_px", 0x91EA20:b"coin_to_oracle_px",
    0x91EA31:b"coin_to_external_perp_px", 0x937C85:b"b", 0x937CFF:b"f", 0x937C86:b"s",
    0x91FB47:b"update", 0x91FB4D:b"newSz", 0x91FB38:b"new", 0x91FB3B:b"insertBefore",
    0x91FB52:b"remove", 0x91F947:p.DATA[r.MSG], 0x4594C0:b"backstop", 0x928D0D:b"market",
    0x935EC9:b"A", 0x935EC5:b"B", 0x455D40:b"0123456789abcdef",
    0x91FC78:b"raw_book_diff", 0x91E457:b"liquidation", 0x91E596:b"trigger",
    0x91FB1D:b"trade_dir_override", 0x91E541:b"tif", 0x458F48:b"feeToken",
    0x91FB2F:b"side_info", 0x91FC6E:b"oracle_pxs", 0x91E643:b"order", 0x459108:b"children",
})
q.GOALS = FIELDS
base_role = q.role


def role(a):
    if a in TABLES:
        return 2, RECORD_NAMES[TABLES[a][0]]+" table"
    return base_role(a)


q.role = role
