"""Static evidence for Linux node #115 account changes. No captured code runs."""
import importlib.util
from pathlib import Path
import struct

HERE = Path(__file__).resolve().parent
PREV = HERE.parent / "RE-008-i3926-query-writers"
spec = importlib.util.spec_from_file_location("query_bindings", PREV / "verify.py")
q = importlib.util.module_from_spec(spec)
spec.loader.exec_module(q)
r, p, elf, require = q.r, q.p, q.elf, q.require

CLOCK, WRITER, SEQ, TREE = 0x4E3BA60, 0x50E0970, 0x500E360, 0x513C510
STATE, SUMMARY, MONEY = 0x4D54050, 0x4D53900, 0x57CDCF0
VEC, ASSET, TAG, POSITION = 0x50749D0, 0x4D537E0, 0x50993C0, 0x514CE10
LEVERAGE, FUNDING, APPEND = 0x53453C0, 0x5345270, 0x5B2C010
DESCRIPTOR = 0x649B9D8
LABELS = (b"FAssetPosition", b"oneWay")
POINTERS = (0x915F9A, 0x915FA8)
SITES = (
    (0x50FC360, 0x50FCE37, 0x158),
    (0x50FD0E0, 0x50FDBA7, 0x158),
    (0x50FDE50, 0x50FE8F7, 0x158),
    (0x50FEBA0, 0x50FEEB0, 0x220),
)
PANIC = [r.MSG, 0x64A1EA0, r.PANIC]
SYNTAX = 0x64E0B08
JOIN = [r.ESC, r.ESC] + PANIC + [r.RES]*6
AMOUNT = 0x507EFC0
# Function roles and target order are fixed independently of the new object.
CLOSE = [0x915F99, APPEND, SYNTAX, r.RES]
FIELDS = {
    CLOCK: [0x64E0F80, r.FREE, 0x64E0020, 0x4E507B0, WRITER, 0x64E0F88,
            0x14C3950, 0x1533E80, 0x14C4D00, r.RESUME],
    WRITER: [0x64DF480, r.STAMP, r.FREE, r.FREE, 0x4597C8, r.ESC, r.DROP, r.FREE,
             0x45A20C, r.ESC, q.HEX, r.ESC, STATE, 0x91B3D0, APPEND, SEQ, q.LINE,
             0x4597C8, r.ESC, 0x45A20C, r.ESC, q.HEX, r.ESC, STATE, SEQ]
            + [r.RES]*31 + [q.R2, r.RES, 0x64DF498, r.FREE, r.RESUME],
    SEQ: [TREE, q.RAW, STATE]*2 + [r.RES]*4 + [TREE] + [r.RES]*6,
    TREE: [0x64A3718, 0x64DF830, 0x64A2068, 0x64DF830],
    STATE: [0x915FDF, 0x506B840, 0x915FEC, 0x506B840, 0x915FFE, AMOUNT, 0x916018,
            AMOUNT, 0x4E0B1C0, 0x459E8C, 0x5077210] + CLOSE,
    0x506B840: [r.ESC, SUMMARY] + PANIC + [r.RES]*4,
    SUMMARY: [0x915FAE, AMOUNT, 0x915FBA, AMOUNT, 0x915FC5, AMOUNT, 0x915FD0, AMOUNT] + CLOSE,
    AMOUNT: [r.ESC, MONEY] + PANIC + [r.RES]*4,
    MONEY: [0x64E5BD8, r.ESC, r.FREE, r.RES, r.RES, r.FREE, r.RESUME],
    0x4E0B1C0: [0x916024, VEC, SYNTAX],
    VEC: [r.ESC, ASSET, ASSET, r.RES] + PANIC + [r.RES]*6,
    ASSET: [0x45A144, DESCRIPTOR, TAG, 0x459870, 0x50990D0, SYNTAX, r.RES, r.RES],
    TAG: JOIN,
    0x50990D0: [r.ESC, POSITION] + PANIC + [r.RES]*4,
    POSITION: [0x459EC0, 0x506BEE0, 0x91E493, AMOUNT, 0x458F18, 0x5073FB0,
               0x91E496, 0x5076700, 0x91E49D, AMOUNT, 0x91E4AA, AMOUNT,
               0x91E4B7, AMOUNT, 0x91E4C5, 0x5076700, 0x91E4D2, AMOUNT,
               0x520A120, 0x52098F0, 0x91E3DC, APPEND, SYNTAX, r.RES],
    0x506BEE0: JOIN,
    0x5073FB0: [r.ESC, LEVERAGE] + PANIC + [r.RES]*4,
    0x5076700: [r.ESC, MONEY] + PANIC + [r.RES]*5,
    0x520A120: [0x91E4DC, 0x508C300, SYNTAX],
    0x52098F0: [0x91E4E7, 0x5078250, SYNTAX],
    0x508C300: [r.ESC, r.DIGITS, r.DIGITS, r.COPY] + PANIC + [r.RES]*5,
    0x5078250: [r.ESC, FUNDING] + PANIC + [r.RES]*4,
    LEVERAGE: [0x45A144, 0x458E00, 0x509A2B0, 0x9245DD, 0x506B1F0,
               0x9245E2, AMOUNT, 0x9245A9, APPEND, 0x45A144, 0x9245D8, 0x509A2B0,
               0x9245DD, 0x506B1F0, SYNTAX, r.RES, r.RES, r.RES],
    FUNDING: [0x9245BD, AMOUNT, 0x9245C4, AMOUNT, 0x9245CD, AMOUNT, SYNTAX, r.RES, r.RES],
    0x509A2B0: JOIN,
    r.DEC: r.GOALS[r.DEC],
    0x50FBEC0: [r.DIGITS]*3 + [0x64A19F0, 0x64DF848, 0x64A19F0, 0x64DF520],
    APPEND: [r.COPY, r.RES],
    0x5077210: [r.ESC, r.DEC, r.COPY] + PANIC + [r.RES]*5,
    0x506B1F0: [r.ESC, 0x50FBEC0, r.COPY] + PANIC + [r.RES]*5,
    **{a: q.GOALS[a] for a in (r.ESC, q.RAW, r.DROP, q.LINE)},
}
q.GOALS.update(FIELDS)
q.GOT.update({0x64E5BD8: (0x44A61D0, "amount7decimal"),
              0x64DF830: (0x1680C10, "option13unwrap_failed")})
q.DIRECT.update({
    WRITER: "records3put", SEQ: "11collect_seq", TREE: "4next",
    APPEND: "17extend_from_slice", STATE: "diag..State", MONEY: "diag..Amount",
    SUMMARY: "diag..Margin", ASSET: "diag..FAssetPosition", POSITION: "diag..Position",
    0x4E0B1C0: "9positions", 0x520A120: "7maximum", 0x52098F0: "7funding",
    LEVERAGE: "diag..Leverage", FUNDING: "diag..Funding", r.DEC: "5write",
    0x50FBEC0: "5write",
})
q.DIRECT.update({a: "15serialize_entry" for a in
                 (0x506B840, AMOUNT, VEC, TAG, 0x50990D0, 0x506BEE0, 0x5073FB0, 0x5076700,
                  0x508C300, 0x5078250, 0x509A2B0, 0x506B1F0, 0x5077210)})
q.LITERALS.update({
    0x4597C8: b"Snapshot", 0x45A20C: b"Diff", 0x91B3D0: b"]",
    0x915FDF: b"marginSummary", 0x915FEC: b"crossMarginSummary",
    0x915FFE: b"crossMaintenanceMarginUsed", 0x916018: b"withdrawable",
    0x916024: b"assetPositions", 0x459E8C: b"time",
    0x915FAE: b"accountValue", 0x915FBA: b"totalNtlPos", 0x915FC5: b"totalRawUsd",
    0x915FD0: b"totalMarginUsed", 0x45A144: b"type", 0x459870: b"position",
    0x459EC0: b"coin", 0x91E493: b"szi", 0x458F18: b"leverage", 0x91E496: b"entryPx",
    0x91E49D: b"positionValue", 0x91E4AA: b"unrealizedPnl", 0x91E4B7: b"returnOnEquity",
    0x91E4C5: b"liquidationPx", 0x91E4D2: b"marginUsed", 0x91E4DC: b"maxLeverage",
    0x91E4E7: b"cumFunding", 0x9245BD: b"allTime", 0x9245C4: b"sinceOpen",
    0x9245CD: b"sinceChange", 0x458E00: b"isolated", 0x9245DD: b"value",
    0x9245E2: b"rawUsd", 0x9245D8: b"cross", r.DIGITS: p.DATA[r.DIGITS],
    0x915F99: b"}", 0x9245A9: b"}", 0x91E3DC: b"}",
})
NAV = b"alloc/src/collections/btree/navigate.rs"
q.LOCATIONS.update({0x64A19F0: (b"src/lib.rs", 215, 1),
                    0x64A1A08: (b"src/lib.rs", 224, 1),
                    0x64A3718: (NAV, 534, 47), 0x64A2068: (NAV, 161, 36)})


def tag_layout(raw, names):
    # Rust permits padding after the four-byte variant index.
    require(len(raw) == 40 and raw[:36] == struct.pack("<QQQQI", 0, 14, 0, 6, 0),
            "variant descriptor layout")
    require(tuple(names) == LABELS, "adjacent tag data")


def target_tag(pointers):
    require(tuple(pointers) == POINTERS, "relative tag pointers")
    tag_layout(r.read(DESCRIPTOR, 40), [r.read(a, len(s)) for a, s in zip(pointers, LABELS, strict=True)])


def expect(a, fields):
    decoded = {a+i.address: f"{i.mnemonic} {i.op_str}" for i in r.decode(r.body(a))}
    require(fields.items() <= decoded.items(), f"field order {a:#x}")


def origins():
    for entry, site, base in SITES:
        last = entry == 0x50FEBA0
        ptr = r.read(site, 5)
        require(ptr[0] == 0xE8 and r.destination(ptr, site, 1) == CLOCK, "caller to clock")
        expect(entry, {
            site-(39 if last else 37): f"mov qword ptr [rsp + {base+16:#x}], r15",
            site-(27 if last else 24): f"mov qword ptr [rsp + {base+24:#x}], rdx",
            site-(11 if last else 8): f"lea rdx, [rsp + {base:#x}]",
        })
        print("producer", hex(entry), hex(site), ptr.hex(), hex(CLOCK))
    expect(WRITER, {
        0x50E0A32: "mov r15, qword ptr [r13 + 0x10]",
        0x50E0A36: "mov rbx, qword ptr [r13 + 0x18]",
        0x50E0A95: "cmp qword ptr [r15], rcx",
        0x50E0A9E: "mov r13, qword ptr [r15 + 8]",
        0x50E0C1D: "lea rdx, [r15 + 0x70]",
        0x50E0CDB: "mov rdi, r15",
        0x50E0EB8: "add r15, 0x88",
        0x50E0EBF: "add rbx, -0x88",
        0x50E0EF4: "movabs rax, 0x8000000000000000",
        0x50E0F07: "mov r13, qword ptr [r15 + 8]",
        0x50E1078: "lea rdx, [r15 + 0x70]",
    })
    expect(SEQ, {
        0x500E443: "lea rax, [r15 + 0x88]",
        0x500E44F: "lea r12, [r15 + 0x18]",
        0x500E4BA: "lea rax, [r15 + 0x88]",
        0x500E4C6: "lea r12, [r15 + 0x18]",
        0x500E4E0: "mov r15, rax",
        0x500E4E3: "mov r12, rdx",
        0x500E522: "mov esi, 0x2a",
        0x500E527: "mov ecx, 0x14",
        0x500E52C: "mov rdx, r15",
        0x500E55F: "mov rdi, r12",
    })
    expect(ASSET, {0x4D5381E: "lea rcx, [rip + 0x17481b3]"})
    expect(TAG, {TAG+0x87: "mov rsi, qword ptr [rbx + 0x10]",
                 TAG+0x8B: "mov rdx, qword ptr [rbx + 0x18]",
                 TAG+0xA3: "mov byte ptr [rcx + rax], 0x3a"})
    target_tag((r.dyn[DESCRIPTOR], r.dyn[DESCRIPTOR+16]))
    for slot in (0x64A19F0, 0x64A1A08):
        size, = struct.unpack("<Q", r.read(slot+8, 8))
        require(r.read(r.dyn[slot], size).endswith(b"/itoa/src/lib.rs"), "decimal source")
    for a, dests in FIELDS.items():
        require(len(q.offsets(a)) == len(dests), "all external instructions")
        for dest in dests:
            if dest in q.LITERALS:
                literal = q.LITERALS[dest]
                require(r.read(dest, len(literal)) == literal, f"constant {dest:#x}")
            if dest in q.GOT:
                require(r.dyn[dest] == q.GOT[dest][0], f"slot {dest:#x}")
            if dest in q.IMPORTS:
                p.import_at(q.stream.target(), dest, q.IMPORTS[dest])
    print("node", len(FIELDS), "bodies", sum(map(len, FIELDS.values())), "external operands")
