"""Trace the actual dispatch tables in the RE-009 decode-full link and node #115."""
import json
from pathlib import Path
import struct
import sys

BASE = Path("research/work-items")
FULL = BASE / "RE-009-i3910-decode-full"
INDIRECT = BASE / "RE-009-i3910-indirect-fp"
OLD = BASE / "RE-002-node115-bytes-block-link"
HERE = Path(__file__).resolve().parent
sys.path[:0] = ["tools", str(INDIRECT)]
import flow as f  # noqa: E402
from flow import require, sha, via_rip  # noqa: E402

ELF_SHA = "68dd5dccfda1c414418b07a7cb89dbcd44bd552c58e8df8ddd6dbbb81c4e86af"
READER, ADMIT = 0x1968F20, 0x41D5D90
ENUM, BLOCK, SEALED, HEADER, BYTES = 0x17B82E0, 0x18EABC0, 0x1BF2A40, 0x1A9EF20, 0x18BE2A0
BINARY, ARRAY, STRING, HEX = 0x26912B0, 0x2691610, 0x2691ED0, 0x167AFD0
STATIC, SPARE, ODD, EVEN = 0x6403FC0, 0x6404008, 0x64040C0, 0x64040E8
TABLES = {STATIC: "static", SPARE: "shared", ODD: "promotable_odd", EVEN: "promotable_even"}
SELECTION = {
    BINARY: {0x4F: EVEN, 0x67: STATIC, 0x7C: ODD},
    ARRAY: {0x155: EVEN, 0x170: STATIC, 0x21B: SPARE, 0x230: ODD},
    STRING: {0x5D: EVEN, 0x95: SPARE, 0xAD: STATIC, 0xC2: ODD},
}
EDGES = {
    READER: {ENUM: [0x1D4, 0x81D], ADMIT: [0x4CE, 0xC75]},
    ENUM: {BLOCK: [0x110]}, BLOCK: {SEALED: [0x70B, 0xA53]},
    SEALED: {HEADER: [0x2AC, 0xC3A]}, HEADER: {BYTES: [0x1138, 0x2E5E]},
    BYTES: {BINARY: [0x339, 0x54F], ARRAY: [0x1B3], STRING: [0x5A5]},
}
NEGATIVES = {ADMIT: (0x15, 0x176CC20), STRING: (0x1C, HEX)}


def target():
    return f.Binary(json.loads((INDIRECT / "inputs.json").read_text()))


def dumps(row):
    return (json.dumps(row, indent=2, ensure_ascii=True) + "\n").encode()


def capture(path):
    """Extract only from the earlier compiled link. Its root is fixed by decode-full."""
    blob = Path(path).read_bytes()
    require(sha(blob) == ELF_SHA, "wrong native build")
    image = f.u.Image(blob)
    dy = image.secs[".rela.dyn"]
    rel = {}
    for s, info, v in struct.iter_unpack("<QQq", blob[dy["offset"]:dy["offset"]+dy["size"]]):
        if info == 8:
            require(s not in rel, "duplicate relative slot")
            rel[s] = v
    decoder = f.cs.Cs(f.cs.CS_ARCH_X86, f.cs.CS_MODE_64)
    decoder.detail = True
    pieces, rows, slots = bytearray(), [], {}
    seen = set()

    def emitted(pc):
        if pc in seen:
            return
        seen.add(pc)
        size = image.fdes[pc]["end"] - pc
        body = image.body(pc, size)
        rows.append(dict(address=pc, size=size, offset=len(pieces), symbol=image.names[pc],
                         sha256=sha(body)))
        pieces.extend(body)

    def relative(s):
        slots[s] = rel[s]
        return rel[s]

    def edge(pc):
        i = next(decoder.disasm(image.body(pc, 15), pc, 1))
        if i.operands[0].type == f.IMM:
            return i.operands[0].imm
        s = via_rip(i)
        return s if i.mnemonic == "lea" else relative(s)

    addr = {READER: int(json.loads((FULL / "link.json").read_text())["start"], 0)}
    for key, callees in EDGES.items():
        emitted(addr[key])
        for child, uses in callees.items():
            dest, = {edge(addr[key] + off) for off in uses}
            addr[child] = dest
            emitted(dest)
    for key, choices in SELECTION.items():
        for off in choices:
            table = edge(addr[key] + off)
            p = image._offset(".data.rel.ro", table)
            require(blob[p:p + 40] == bytes(40), "native file words")
            for n in range(5):
                emitted(relative(table + n * 8))
    for key, (off, _) in NEGATIVES.items():
        emitted(edge(addr[key] + off))
    meta = dict(elf_sha256=sha(blob), sha256=sha(pieces), functions=rows,
                relative=sorted([s, v] for s, v in slots.items()))
    return dumps(meta), bytes(pieces)


def address(i, relative):
    if i.operands[0].type == f.IMM:
        return i.operands[0].imm
    s = via_rip(i)
    require(s is not None, "expected RIP field")
    if i.mnemonic == "lea":
        return s
    kind, addr = relative[s]
    require(kind == 8, "expected RELATIVE")
    return addr


def mask(code, start, size):
    """Only external rel32 branches and RIP+disp32. RIP always has four disp bytes."""
    offsets = []
    for i in code:
        if via_rip(i) is not None:
            pos = i.disp_offset
            require(pos > 0 and i.size >= pos + 4 and
                    int.from_bytes(i.bytes[pos:pos+4], "little", signed=True) + f.end(i) == via_rip(i),
                    "RIP displacement width")
        elif (i.mnemonic in ("call", "jmp") and i.operands[0].type == f.IMM
              and not start <= i.operands[0].imm < start + size):
            pos = i.imm_offset
            require(pos > 0 and i.imm_size == 4, "external branch width")
        else:
            continue
        offsets.append(i.address - start + pos)
    return offsets


def normalize(data, offsets):
    result = bytearray(data)
    for off in offsets:
        result[off:off+4] = bytes(4)
    return bytes(result)


def replay(binary, metadata, blob):
    m = json.loads(metadata)
    full = json.loads((FULL / "link.json").read_text())
    require(m["elf_sha256"] == full["elf_sha256"] == ELF_SHA and m["sha256"] == sha(blob),
            "linked capture")
    prior = json.loads((OLD / "linked-comparison.json").read_text())
    require(prior["target_sha256"] == f.u.SHA256, "bytes-block target")
    group = prior["tables"]
    pointers = {group["first"]+at: dest for at, dest in group["pointers"]}
    require(sha(binary.read(".data.rel.ro", group["first"], group["stop"] - group["first"])) ==
            group["sha256"], "prior linked group")
    bodies, symbols, ops = {}, {}, {}
    used = 0
    for row in m["functions"]:
        a, n = row["address"], row["size"]
        body = blob[used:used + n]
        require(row["offset"] == used and a not in bodies and len(body) == n and
                sha(body) == row["sha256"], "capture boundaries")
        bodies[a], symbols[a] = body, row["symbol"]
        used += n
        code = list(binary.decoder.disasm(body, a))
        require(code[0].address == a and f.end(code[-1]) == a + n and
                all(f.end(i) == j.address for i, j in zip(code, code[1:])), "full native FDE")
        ops[a] = {i.address-a: i for i in code}
    require(used == len(blob), "trailing code")
    slots = {s: (8, v) for s, v in m["relative"]}
    require(len(slots) == len(m["relative"]), "unique native slots")
    start = int(full["start"], 0)
    require(bodies[start] == (FULL / "linked.bin").read_bytes(), "same reader")
    paired = {READER: start}
    tbl = {}
    uses = []
    table_slots = []
    for a, calls in EDGES.items():
        tc = binary.decode(a)
        for child, offsets in calls.items():
            actual = [i.address-a for i in tc if i.mnemonic in ("call", "jmp") and binary.dest(i) == child]
            require(actual == offsets, "target caller edges")
            for k in offsets:
                i = ops[paired[a]][k]
                dest = address(i, slots)
                require(i.mnemonic in ("call", "jmp") and paired.setdefault(child, dest) == dest,
                        "native callee disagreement")
                uses.append([hex(a), hex(k), hex(child), hex(dest)])
    for a, choices in SELECTION.items():
        code = {i.address - a: i for i in binary.decode(a)}
        for k, t in choices.items():
            i = ops[paired[a]][k]
            v = address(i, slots)
            require(address(code[k], binary.rela) == t and tbl.setdefault(t, v) == v,
                    "corresponding visitor selects a different table")
            uses.append([hex(a), hex(k), hex(t), hex(v)])
    require(len(set(tbl.values())) == len(TABLES) == len(tbl), "independent table addresses")
    for t, kind in TABLES.items():
        require(binary.read(".data.rel.ro", t, 40) == bytes(40), "target file words")
        for off, method in enumerate(("clone", "to_vec", "to_mut", "is_unique", "drop")):
            l, r = t + 8 * off, tbl[t] + 8 * off
            a, c = pointers[l], slots[r][1]
            stem = kind if method != "is_unique" or not kind.startswith("promotable") else "promotable"
            require(stem + "_" + method in symbols[c] and binary.rela[l] == (8, a) and
                    paired.setdefault(a, c) == c, "method or pointer mismatch")
            table_slots.append([hex(t), hex(l), 8, hex(a), hex(tbl[t]), hex(r), hex(c), stem + "_" + method])
    mismatch, records = [], []
    for parent, (off, a) in NEGATIVES.items():
        c = address(ops[paired[parent]][off], slots)
        call = next(i for i in binary.decode(parent) if i.address == parent + off)
        require(address(call, binary.rela) == a and binary.image.fdes[a]["end"]-a != len(bodies[c]),
                "negative helper changed")
        mismatch.append(dict(target=hex(a), built=hex(c), target_bytes=binary.image.fdes[a]["end"]-a,
                             built_bytes=len(bodies[c]), symbol=symbols[c]))
    require(set(bodies) == set(paired.values()) | {int(x["built"], 0) for x in mismatch}, "all native functions")
    for a, c in paired.items():
        n = binary.image.fdes[a]["end"] - a
        x, y = binary.image.body(a, n), bodies[c]
        fields = mask(list(ops[c].values()), c, n)
        require(n == len(y) and fields == mask(binary.decode(a), a, n), "mask form mismatch")
        if a == READER:
            require(fields == [r["offset"] for r in full["relocations"]], "reader mask changed")
        require(normalize(x, fields) == normalize(y, fields), f"non-address machine code mismatch at {a:#x}")
        records.append(dict(target=hex(a), native=hex(c), size=n, target_sha256=sha(x),
                            linked_sha256=sha(y), masked_sha256=sha(normalize(y, fields)),
                            fields=fields, symbol=symbols[c]))
    return dict(target_sha256=f.u.SHA256, elf_sha256=ELF_SHA, prior=sha((OLD / "linked-comparison.json").read_bytes()),
                chain=uses, slots=table_slots, matched=records, different=mismatch)
