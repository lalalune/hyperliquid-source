"""The compact logging calls on the three #115 archive stores."""
import importlib.util
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WORK = ROOT / "research/work-items"
spec = importlib.util.spec_from_file_location("archive_support", WORK / "RE-008-i3926-query-writers/verify.py")
q = importlib.util.module_from_spec(spec)
spec.loader.exec_module(q)
elf, p, r, require = q.elf, q.p, q.r, q.require

# name, producer, call, rolling writer, bare writer
ROUTES = (
    ("by_block", 0x57C49F0, 0x57C4D58, 0x4E3C1E0, 0x50DFA20),
    ("by_tx", 0x57C5120, 0x57C5466, 0x4E3AB60, 0x50E32A0),
    ("daily", 0x5B57860, 0x5B578B9, 0x4E39E40, 0x50E39E0),
    ("by_height", 0x5828A30, 0x5828BC2, 0x4E3A980, 0x50E4C70),
)
DIRECT = {put for _,_,_,_,put in ROUTES}
ROLLING = {clock:put for _,_,_,clock,put in ROUTES}
INDEX, PAIR, DAILY, RECORD = [row[-1] for row in ROUTES]
KEY, LOOKUP, BLOCK, CLOSE = 0x4E2D7F0, 0x5B57620, 0x5AF62F0, 0x5B67E00
SSSE3, WORD = 0x4EF75A0, 0x5077210
SHARED = (r.ESC, r.RES, q.GROW, q.R2, q.GROW2, q.LINE, q.LINER, q.FILES, q.BUF,
          r.DROP, q.E2, q.E3)
WINDOWS = DIRECT | set(ROLLING) | {q.LINER}
NAMES = (KEY, LOOKUP, BLOCK, CLOSE)
DIAGNOSTIC = {0x507C540, 0x507B4B0, 0x508ECB0, 0x5084B90, 0x50A1860, WORD}


def line(components, reserves):
    return [0x64DF480, *components, r.FREE, r.FREE, r.DROP, r.FREE, q.LINE,
            *([r.RES]*reserves), q.R2, 0x64DF498, r.FREE, r.RESUME]


FIELDS = {
    INDEX: [0x64DF480, KEY, r.FREE, r.DEC, r.COPY, r.FREE, r.DROP, r.FREE, q.LINE,
            *([r.RES]*5), q.R2, 0x64DF498, r.FREE, r.RESUME],
    PAIR: line([KEY, LOOKUP], 4),
    DAILY: line([r.STAMP, BLOCK], 2),
    RECORD: line([r.DEC, r.COPY, BLOCK], 3),
    LOOKUP: [0x93E70C, WORD, 0x93E2A0, WORD, 0x64E0B08, r.RES, r.RES],
    BLOCK: [0x93EA3B, 0x507C540, 0x459188, 0x507B4B0, 0x93EA40, 0x508ECB0,
            0x93EA4A, 0x5084B90, 0x93EA5F, 0x50A1860, CLOSE, 0x64E0B08, r.RES],
    CLOSE: [r.RES],
    KEY: [0x64DFA60, 0x455D40, 0x64DFA68, SSSE3, r.ESC, r.RES, r.RES],
    SSSE3: [0x4503B0]+[0x455D40]*3,
    r.DEC: [0x91B2FC]*3 + [0x64A1A08, 0x64DF848, 0x64A1A08, 0x64DF520],
    **{a:q.GOALS[a] for a in SHARED},
}
for a,b in ROLLING.items():
    FIELDS[a] = [0x64E0F80, r.FREE, 0x64E0020, q.LINER, b, 0x64E0F88,
                 0x14C3950, 0x1533E80, q.E2, r.RESUME]

q.GOALS = FIELDS
q.GOT.update({0x64DFA60:(0x6500098, "6detect5cache5CACHE"), 0x64DFA68:(0x5CADD50, "21detect_and_initialize")})
q.DIRECT.update({
    **{a:"7records3put" for a in DIRECT},
    **{a:"15serialize_entry" for a in DIAGNOSTIC},
    KEY:"diag..Key$", LOOKUP:"payload..Lookup$", BLOCK:"payload..Archive$",
    CLOSE:"14archive_finish", SSSE3:"12encode_ssse3",
})
q.LITERALS.update({
    0x93E70C:b"blockNumber", 0x93E2A0:b"index", 0x93EA3B:b"block", 0x459188:b"receipts",
    0x93EA40:b"system_txs", 0x93EA4A:b"read_precompile_calls", 0x93EA5F:b"highest_precompile_address",
    0x4503B0:bytes([15])*16, 0x455D40:b"0123456789abcdef", 0x91B2FC:p.DATA[r.DIGITS],
})
q.LOCATIONS[0x64A1A08] = (b"src/lib.rs",224,1)
