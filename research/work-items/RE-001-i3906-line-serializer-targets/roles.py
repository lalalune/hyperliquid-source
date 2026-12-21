"""Independent field roles and the compact-line call graph for Linux #115."""
import importlib.util
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BASE = ROOT / "research/work-items/RE-008-i3926-query-writers"
spec = importlib.util.spec_from_file_location("line_refs", BASE / "verify.py")
q = importlib.util.module_from_spec(spec)
spec.loader.exec_module(q)
p, r, require, elf = q.p, q.r, q.require, q.elf

CATCH, LIVE, REPLICA = 0x25F4BE0, 0x50E6FE0, 0x50E2F80
EARLY, LATE, RECORD = 0x28B5950, 0x537D7B0, 0x4D6D740
RESPONSE, LIST, ENTRY = 0x4D6D170, 0x502D0D0, 0x54834D0
OUTCOME, SUCCESS, TABLE = 0x59227C0, 0x4D8E0A0, 0x914DE4
ROOTS = {CATCH: EARLY, LIVE: LATE, REPLICA: RECORD}
NEW = (EARLY, LATE, RECORD, RESPONSE, LIST, OUTCOME, SUCCESS)
BLOCK, SIGNED, FORK = 0x4D6D5C0, 0x53CAF10, 0x4D6DE30
ESC, RAW, NUM, RES, SYNTAX = r.ESC, q.RAW, r.DEC, r.RES, 0x64E0B08
VALUE, TAG, END = 0x5077210, 0x50993C0, 0x5B2C010
DIGEST, ROUND, ADAPTER = 0x5073B20, 0x50783D0, 0x506D150
PANIC = [r.MSG, 0x64A1EA0, r.PANIC]
BASIC = [SYNTAX, RES, RES]
LOW_ESC, LOW_RAW, LOW_RES, LOW_NUM = 0x25BF330, 0x26310E0, 0x231E050, 0x25FBA40
LOW_PANIC = [0x5F2167, 0x6433B98, r.PANIC]
HEAP = 0x64DF498
SUCCESS_TABLE = (
    # label, offset from 0x4d8e0a0, string, entry writer
    ("order",              0x01F, 0x91622D, 0x5086350),
    ("cancel",             0x47D, 0x9161B1, 0x5088BF0),
    ("createVault",        0x305, 0x9161D0, ADAPTER),
    ("liquidation",        0x382, 0x917102, 0x507BF10),
    ("twapOrder",          0x18B, 0x916315, 0x509E1F0),
    ("twapCancel",         0x4FB, 0x91630B, 0x5098C90),
    ("trailingStop",       0x5F7, 0x916657, 0x5072AD0),
    ("createSubAccount",   0x400, 0x450960, ADAPTER),
    ("token",              0x6EF, 0x91710D, 0x5079EE0),
    ("spot",               0x287, 0x45A090, 0x5079EE0),
    ("validatorVote",      0x675, 0x917112, 0x5079CC0),
    ("governanceProposal", 0x10E, 0x91711F, DIGEST),
    ("setGlobal",          0x209, 0x917131, 0x5073790),
    ("delayed",            0x579, 0x91713A, 0x5084940),
    ("default",            0x09D, 0x91678A, None),
)
DESCRIPTORS = {
    0x64B6678: (b"FSignedActionResult", 0x93806A, b"ok", 0x938083, 0),
    0x64B66A0: (b"FSignedActionResult", 0x93806A, b"err", 0x938085, 1),
}
arms = [TABLE]
for index, (label, offset, name, writer) in sorted(enumerate(SUCCESS_TABLE), key=lambda x: x[1][1]):
    descriptor = 0x649C4F8 + 40*index
    DESCRIPTORS[descriptor] = (b"FActionSuccess", 0x9170F4, label.encode(), name, index)
    arms.extend([0x45A144, descriptor, TAG])
    if writer is not None:
        arms.extend([0x45A158, writer])
arms += [0x915F99, END, SYNTAX] + [RES]*15


def line(item, drop):
    return [0x64DF480, item, r.FREE, r.FREE, drop, r.FREE, q.LINE, q.R2, HEAP, r.FREE, r.RESUME]


def key_value(item, reserves=4):
    return [ESC, item] + PANIC + [RES]*reserves


def numbers(digits, loc):
    return [digits]*3 + [loc, 0x64DF848, loc, 0x64DF520]


STR = [ESC, ESC] + PANIC + [RES]*6
MEMBERS = {
    0x5086350: 0x518A360, 0x5088BF0: 0x518A710, 0x509E1F0: 0x5184090,
    0x5098C90: 0x5184170, 0x5072AD0: 0x518BB20, 0x5084940: 0x4D75F50,
    0x508EB30: 0x51833F0, 0x50686F0: 0x51837D0, 0x507F8C0: 0x4D762B0,
}
FIELDS = {
    CATCH: line(EARLY, 0x25F9BF0), LIVE: line(LATE, r.DROP), REPLICA: line(RECORD, r.DROP),
    EARLY: [0x5FF124, 0x25A0120, 0x5FEC4D, 0x2599420, SYNTAX, LOW_RES, LOW_RES],
    LATE: [0x924ED9, VALUE, 0x9247D0, DIGEST]+BASIC,
    RECORD: [0x916931, 0x50818F0, 0x91693B, 0x506E230, 0x9160F9, VALUE]+BASIC,
    0x25A0120: [LOW_ESC, LOW_NUM, r.COPY]+LOW_PANIC+[LOW_RES]*5,
    VALUE: [ESC, NUM, r.COPY]+PANIC+[RES]*5,
    0x2599420: [LOW_ESC, LOW_RAW]+LOW_PANIC+[LOW_RES]*4,
    DIGEST: key_value(RAW), 0x50818F0: key_value(BLOCK), 0x506E230: key_value(RESPONSE, 5),
    BLOCK: [0x459E8C, 0x5076270, 0x916910, 0x5075DB0, 0x9160FF, ROUND, 0x916925, ROUND,
            0x4E0B070, 0x4E0A650, 0x915F99, END, SYNTAX, RES],
    RESPONSE: [0x459E7C, ESC, RAW, 0x459FF0, ESC, LIST]+[RES]*9,
    LIST: [RAW, ENTRY, ENTRY]+[RES]*9,
    ENTRY: [0x459FA4, 0x5072C50, 0x929AE0, 0x507AC50]+BASIC,
    0x5072C50: key_value(RAW, 5), 0x507AC50: key_value(OUTCOME),
    OUTCOME: [0x93807D, 0x64B66A0, TAG, 0x459540, 0x509A4C0, 0x93807D, 0x64B6678, TAG,
              0x459540, 0x5086930, SYNTAX]+[RES]*3,
    TAG: STR, 0x509A4C0: STR, 0x5086930: key_value(SUCCESS), SUCCESS: arms,
    0x5076270: key_value(r.STAMP), ROUND: [ESC, q.DEC, r.COPY]+PANIC+[RES]*5,
    0x5075DB0: [ESC, RAW, SIGNED, RAW, SIGNED]+[RES]*4+PANIC+[RES]*9,
    SIGNED: [0x9251F0, 0x5090810, 0x9251FE, ADAPTER, 0x925209, 0x5079EE0]+BASIC,
    0x5079EE0: [ESC, 0x4DFE400, r.COPY]+PANIC+[RES]*5,
    0x4E0B070: [0x459180, 0x50878E0, SYNTAX],
    0x4E0A650: [0x459AD0, ADAPTER, SYNTAX],
    0x50878E0: key_value(FORK), ADAPTER: key_value(RAW),
    FORK: [0x916940, VALUE, 0x9160FF, ROUND]+BASIC,
    **{a: key_value(v) for a, v in MEMBERS.items()},
    0x5079CC0: [ESC]+PANIC+[RES]*6,
    0x5073790: [ESC]*3+[RES]*3+PANIC+[RES]*8,
    0x507BF10: [ESC, NUM, r.COPY, RES, r.COPY, NUM, RES]+PANIC+[RES]*7,
    0x518A360: [0x459590, 0x5094FE0, RES, RES], 0x518A710: [0x459590, 0x507B950, RES, RES],
    0x5184090: [0x91F283, 0x508EB30, RES, RES], 0x5184170: [0x91F283, 0x50686F0, RES, RES],
    0x518BB20: [0x91E438, VALUE, RES, RES],
    0x4D75F50: [0x916AF1, VALUE, 0x916ACC, 0x507F8C0]+BASIC,
    0x4D762B0: [0x9160F9, VALUE, 0x459C78, VALUE]+BASIC,
    END: [r.COPY, RES], NUM: numbers(0x91B2FC, 0x64A1A08),
    LOW_NUM: numbers(0x5F1383, 0x6433598),
    0x4DFE400: numbers(0x91721D, 0x649CC78),
    LOW_ESC: [LOW_RES if v == RES else v for v in q.GOALS[ESC]],
    LOW_RAW: [q.HEX, LOW_ESC, 0x5F3CBB, LOW_ESC]+[LOW_RES]*3,
    0x25F9BF0: q.GOALS[r.DROP],
    0x5094FE0: [ESC, 0x51899C0, 0x51899C0, RES]+PANIC+[RES]*6,
    0x507B950: [ESC, 0x51837D0, 0x51837D0, RES]+PANIC+[RES]*6,
    0x51837D0: [0x91F27C, ESC, 0x91F277, ESC, ESC]+[RES]*9,
    0x51833F0: [0x91F270, ESC, 0x91E477, VALUE, 0x91F277, ESC, ESC]+[RES]*12+
               [0x91F947, 0x64A3EE8, r.PANIC, RES],
    **{a: q.GOALS[a] for a in (q.DEC, r.DROP, q.RAW, ESC, q.LINE, q.E2, q.R2, q.GROW2)},
}
q.GOALS = FIELDS

# The three placements of the decimal specialization and the two occurrences
# of the escape helper have distinct locations in the two release regions.
NUMBERS = (0x5F1383, 0x91B2FC, 0x9254EA, 0x91721D)
SYMBOLS = {
    CATCH: "7records3put", LIVE: "7records3put", REPLICA: "7records3put",
    EARLY: "diag..Quorum", LATE: "diag..Quorum", RECORD: "diag..Replica",
    BLOCK: "diag..Block", SIGNED: "diag..Signed", RESPONSE: "diag..Response",
    LIST: "11collect_seq", ENTRY: "diag..Outcome", OUTCOME: "diag..FSignedActionResult",
    SUCCESS: "diag..FActionSuccess", END: "17extend_from_slice", FORK: "diag..Hardfork",
    LOW_RAW: "13serialize_raw", LOW_RES: "do_reserve_and_handle",
    LOW_ESC: q.DIRECT[ESC], 0x25F9BF0: q.DIRECT[r.DROP],
    0x4E0B070: "4fork", 0x4E0A650: "7propose",
    0x518A360: "diag..OrderReply", 0x518A710: "diag..CancelReply",
    0x5184090: "diag..TwapOrderReply", 0x5184170: "diag..TwapCancelReply",
    0x518BB20: "diag..TrailingStopReply", 0x4D75F50: "diag..DelayedReply",
    0x51899C0: "diag..OrderStatus", 0x4D762B0: "diag..DelayId", 0x51833F0: "diag..Twap", 0x51837D0: "diag..CancelStatus",
    **{v: q.DIRECT[NUM] for v in (LOW_NUM, 0x4DFE400)},
}
ENTRIES = (0x25A0120, VALUE, 0x2599420, DIGEST, 0x50818F0, 0x506E230, 0x5072C50,
           0x507AC50, TAG, 0x509A4C0, 0x5086930, 0x5076270, ROUND, 0x5075DB0, 0x5079EE0,
           ADAPTER, 0x50878E0, 0x5090810, 0x5079CC0, 0x5073790, 0x507BF10,
           0x5094FE0, 0x507B950, *MEMBERS)
q.DIRECT.update(SYMBOLS)
q.DIRECT.update({a: "15serialize_entry" for a in ENTRIES})
q.LOCATIONS.update({a: (b"src/lib.rs", 224, 1) for a in (0x64A1A08, 0x649CC78, 0x6433598)})
q.LOCATIONS[0x64A3EE8] = (b"src/ser.rs", 768, 42)
q.LOCATIONS[0x6433B98] = (b"src/ser.rs", 641, 42)
q.LITERALS.update({
    0x5FF124: b"height", 0x5FEC4D: b"d", 0x924ED9: b"height", 0x9247D0: b"d",
    0x916931: b"abci_block", 0x91693B: b"resps", 0x9160F9: b"height",
    0x459E8C: b"time", 0x916910: b"signed_action_bundles", 0x9160FF: b"round",
    0x916925: b"parent_round", 0x459180: b"hardfork", 0x459AD0: b"proposer",
    0x916940: b"version", 0x9251F0: b"signed_actions", 0x9251FE: b"broadcaster",
    0x925209: b"broadcaster_nonce", 0x459E7C: b"Hash", 0x459FF0: b"Full",
    0x459FA4: b"user", 0x929AE0: b"res", 0x93807D: b"status", 0x459540: b"response",
    0x45A144: b"type", 0x45A158: b"data", 0x915F99: b"}", 0x5F3CBB: b"0x",
    0x459590: b"statuses", 0x91F283: b"status", 0x91E438: b"oid",
    0x916AF1: b"delayedUntil", 0x916ACC: b"id", 0x459C78: b"tx_index",
    0x5F2167: p.DATA[r.MSG], 0x91F947: p.DATA[r.MSG],
    0x91F27C: b"success", 0x91F277: b"error", 0x91F270: b"running", 0x91E477: b"twapId",
    **{n: p.DATA[r.DIGITS] for n in NUMBERS},
})
ordinary_role = q.role


def role(a):
    if a in DESCRIPTORS:
        name, _, text, _, index = DESCRIPTORS[a]
        return 2, f"{name.decode()} {index} {text.decode()}"
    if a == TABLE:
        return 2, "FActionSuccess jump table"
    if a in NUMBERS:
        return 2, "digit pairs"
    return ordinary_role(a)


q.role = role
