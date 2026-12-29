"""MIT. RE-005 #3907. Read Linux #115 as data. Run from repository root."""
import argparse
import bisect
from collections import defaultdict
import csv
import gzip
import hashlib
import json
from pathlib import Path
import runpy
import struct
import sys

import capstone as cs
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG, X86_REG_RIP, X86_REG_RSP
from elftools.elf.elffile import ELFFile

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
PACKETS = ROOT / "research/work-items"
sys.path.insert(0, str(ROOT / "tools"))
from fde_extents import eh_frame_records, uleb
from byte_progress import compare

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET = ROOT / "artifacts/node/115/hl-node"
INVENTORY = PACKETS / "RE-005-node115-serialization-codec-closure/inventory.tsv"
IMAGE = runpy.run_path(str(PACKETS / "RE-001-node115-function-owners/decode.py"))["Image"]
PREVIOUS = runpy.run_path(str(PACKETS / "RE-005-i3929-serialization-ownership-register-edges/check.py"))
MD = PREVIOUS["MD"]
# Explicit inputs from the #3907 task list, including the false neighbours.
LEADS = {int(x, 16) for x in """
232b9b0 24e8860 26e2c30 2702800 2703230 2a01300 2b6aea0 2cd6de0 2cd8270
2ce1dc0 2cf04a0 2e375a0 2e466b0 477ad40 4959f00 4963c70 4b11390 4dc0330
4de6040 4e09fe0 4ece880 4eff5f0 5200490 542cc40 581d360 5820410 58220e0
5822b90 5823210 58235d0 5823bc0 582b520 5913430 5913680 59138d0 5913b20
5ad0aa0 5b3e0b0 5b571f0 5c4de90 5c4e240""".split()}
# Review allocations for the four external FDEs without an aligned window.
# The evidence for these inferences is rechecked in context().
ROUTE = {0x2b20040: "node-runtime", 0x4fad710: "node-runtime",
         0x4faffd0: "consensus", 0x57e82e0: "consensus"}


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def decode(body, start):
    ins = list(MD.disasm(body, start))
    require(ins and sum(i.size for i in ins) == len(body), f"incomplete decode {start:#x}")
    return ins


def raw(i):
    return [hex(i.address), i.bytes.hex(), i.mnemonic + " " + i.op_str]


def call_target(i, rel):
    op = i.operands[0]
    if op.type == X86_OP_IMM and i.imm_size == 4:
        return op.imm, None
    if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP and not op.mem.index:
        slot = i.address + i.size + op.mem.disp
        return rel.get(slot), slot
    return None, None


def incoming(image, fdes, wanted):
    """Enumerate rel32 and FF 15/25 candidates, confirm boundaries by complete FDE decode."""
    base, p, n, _ = image.sections[".text"]
    text = memoryview(image.data)[p:p+n]
    starts = sorted(fdes)
    slots = {a: b for a, b in image.relative.items()
             if b in wanted and image.inside(".got", a, 8)}
    words = {a: b for a, b in image.relative.items() if b in wanted and a not in slots}
    candidates = set()
    gaps = []
    for op in (b"\xe8", b"\xe9", b"\xff\x15", b"\xff\x25"):
        targets = wanted if len(op) == 1 else slots
        at = p
        while True:
            at = image.data.find(op, at, p+n-4)
            if at < 0:
                break
            va = base + at - p
            end = va + len(op) + 4
            dest = end + struct.unpack_from("<i", text, at-p+len(op))[0]
            if dest in targets:
                s = starts[bisect.bisect_right(starts, va) - 1]
                if end <= fdes[s]["end"]:
                    candidates.add(s)
                else:
                    gaps.append(hex(va))
            at += 1
    edges = []
    for start in sorted(candidates):
        for i in decode(body(image, fdes, start), start):
            if i.mnemonic not in ("call", "jmp"):
                continue
            target, slot = call_target(i, slots)
            if target in wanted:
                edges.append((start, i.address, i.bytes.hex(), i.mnemonic, slot, target))
    return edges, slots, words, gaps


def body(image, fdes, start):
    return image.read(".text", start, fdes[start]["end"] - start)


def lsda(image, fdes, start):
    """Extract the actual #115 call-site table (omitted LPStart, ULEB128 encoding)."""
    addr = fdes[start]["lsda"]
    data = image.read(".gcc_except_table", addr, 1024)
    require(data[0] == 0xff and data[1] in (0x9b, 0xff), "unknown exception header")
    i = 2 if data[1] == 0xff else uleb(data, 2, len(data))[1]
    require(data[i] == 1, "unsupported call-site encoding")
    size, i = uleb(data, i+1, len(data))
    stop = i + size
    rows = []
    while i < stop:
        off, i = uleb(data, i, stop)
        length, i = uleb(data, i, stop)
        pad, i = uleb(data, i, stop)
        action, i = uleb(data, i, stop)
        rows.append((start+off, start+off+length, start+pad if pad else 0, action))
    return {"address": hex(addr), "header_and_calls": data[:stop].hex(),
            "entries": [[hex(a), hex(b), hex(c), d] for a,b,c,d in rows]}, rows


def context(image, fdes, edges, words):
    """Recover the pre-callers and exception tables of the four missing caller extents."""
    actual = [(s, a, slot, t) for s,a,_,_,slot,t in edges if t in ROUTE]
    require(actual == [(0x2e157c0, 0x2e16114, 0x64e87a8, 0x4faffd0),
                       (0x4eca000, 0x4eca145, None, 0x57e82e0),
                       (0x5a82670, 0x5a87a64, 0x64ebb78, 0x4fad710)], "outer references")
    table = 0x6449650
    require(words[table] == 0x2b20040, "task slot")
    methods = [image.relative[table + 8*k] for k in range(7)]
    sizes = struct.unpack("<QQQ", image.read(".data.rel.ro", table+56, 24))
    require(all(m in fdes for m in methods) and sizes == (136,32,48), "task type")
    detail = {"task_methods": list(map(hex, methods)), "task_offsets": sizes}
    for s in ROUTE:
        loc = []
        for i in decode(body(image, fdes, s), s):
            if i.mnemonic == "lea" and i.operands[1].type == X86_OP_MEM:
                m = i.operands[1].mem
                if m.base == X86_REG_RIP:
                    ref = i.address+i.size+m.disp
                    value = image.location(ref)
                    if value and value[0].startswith("node/"):
                        loc.append([*raw(i), hex(ref), *value])
        if s == 0x2b20040:
            require(any(row[4:6] == ["node/src/evm_kvs.rs",61] for row in loc), "runtime owner")
        calls, rows = lsda(image, fdes, s)
        invoked = [(hex(ip), hex(t)) for f,ip,_,_,_,t in edges if f == s]
        landings = sorted({hex(c) for a,b,c,d in rows if c})
        detail[hex(s)] = dict(proposed_review_owner=ROUTE[s], locations=loc, references=invoked,
                              lsda=calls, landing_pads=landings)
    return detail


def stack_callback(ins, states, i):
    """Check the unique direct rsp-relative spill and the unchanged frame before dispatch."""
    require(i.op_str == "qword ptr [rsp + 0x28]" and i.address == 0x58246b4, "stack call")
    writes = []
    for a in ins:
        for op in a.operands:
            if op.type != X86_OP_MEM or op.mem.base != X86_REG_RSP or not op.access & cs.CS_AC_WRITE:
                continue
            require(not op.mem.index, "indexed stack write")
            if op.mem.disp < 0x30 and op.mem.disp + op.size > 0x28:
                writes.append(a)
    require(len(writes) == 1, "callback spill overwritten")
    save = writes[0]
    require(save.address == 0x5824581 and save.op_str == "qword ptr [rsp + 0x28], rdx"
            and states[save.address]["rdx"] == {("input","rdx")}, "spill origin")
    for a in ins:
        if a.address < save.address:
            require(not a.group(cs.CS_GRP_JUMP), "branch bypasses spill")
        if save.address <= a.address < 0x58247af and not a.group(cs.CS_GRP_CALL):
            require(X86_REG_RSP not in a.regs_access()[1], "stack moved")
    return raw(save)


def exception_release(image, fdes, start, instructions):
    """Verify the two RBP cleanup edges via the LSDA and callee-saved RBP."""
    calls, rows = lsda(image, fdes, start)
    rel = [(a-start,b-start,c-start if c else 0,d) for a,b,c,d in rows]
    require(rel == [(0x5f,0x61,0x9c,0),(0x61,0xf3,0,0),(0xf3,0xf8,0xfa,1)], "drop LSDA")
    by_offset = {i.address-start: i for i in instructions}
    require(by_offset[0x5f].op_str == by_offset[0xf6].op_str == "rbp", "cleanup register")
    require(by_offset[0x9c].mnemonic == "mov" and by_offset[0xfa].mnemonic == "call",
            "landing targets")
    # From the cleanup entry, no escaping local jump or RBP write before the terminal panic.
    for off, i in by_offset.items():
        if off < 0x9c:
            continue
        require("rbp" not in {PREVIOUS["canonical"](i.reg_name(n)) for n in i.regs_access()[1]},
                "cleanup changes rbp")
        if i.group(cs.CS_GRP_JUMP):
            require(i.operands[0].type == X86_OP_IMM and i.operands[0].imm-start >= 0x9c,
                    "cleanup branch leaves region")
    return calls


def dispatch(image, fdes, rows, edges):
    """Non-RIP indirect call sites, separate from computed jumps and error formatting."""
    with TARGET.open("rb") as fp:
        elf = ELFFile(fp)
        dyn = elf.get_section_by_name(".dynsym")
        rela = elf.get_section_by_name(".rela.dyn")
        entries = [r for r in rela.iter_relocations() if r["r_offset"] == 0x64df508]
        require(len(entries) == 1 and entries[0]["r_info_type"] == 6 and entries[0]["r_addend"] == 0
                and dyn.get_symbol(entries[0]["r_info_sym"]).name == "memcpy", "memcpy import")
    slots = {0x64df508: "memcpy", 0x64df4a0: "0x635de30", 0x64e4cb8: "0x5a8e7c0"}
    for a, dest in slots.items():
        if dest != "memcpy":
            require(image.relative[a] == int(dest,16) and int(dest,16) in fdes, "drop helper")
    bindings, indirect, unwind = [], [], {}
    remaining = []
    for s, row in rows.items():
        ins = decode(body(image, fdes, s), s)
        sites = [a for a in ins if a.mnemonic == "call" and a.operands[0].type != X86_OP_IMM
                 and not (a.operands[0].type == X86_OP_MEM and a.operands[0].mem.base == X86_REG_RIP)]
        if not sites:
            continue
        if row["role"] == "fork error formatting":
            remaining.extend([[hex(s), *raw(i)] for i in sites])
            continue
        states, _ = PREVIOUS["flow"](ins)
        for i in sites:
            if i.operands[0].type == X86_OP_MEM:
                defined = stack_callback(ins, states, i)
                value = ("input", "rdx")
            elif i.address not in states:
                require(s in (0x2aa0ec0, 0x4f2f630) and i.address == s+0xf6, "unreachable call")
                unwind[hex(s)] = exception_release(image, fdes, s, ins)
                value, = states[s+0x5f]["rbp"]
                defined = ["LSDA", hex(s+0x5f), hex(s+0x9c)]
            else:
                value, = states[i.address][i.op_str]
                defined = []
            if value[0] == "slot":
                indirect.append([hex(s), *raw(i), defined, hex(value[1]), slots[value[1]]])
                continue
            require(value == ("input","rdx"), "unknown indirect transfer")
            if not defined:
                saves = [raw(a) for a in ins if a.mnemonic == "mov" and a.op_str == i.op_str+", rdx"]
                require(len(saves) == 1, "missing callback save")
                defined = saves[0]
            indirect.append([hex(s), *raw(i), defined, "input", "rdx"])
            contexts = [(f,ip) for f,ip,_,_,_,t in edges if t == s]
            require(contexts, "no vector caller")
            for f, ip in contexts:
                caller = decode(body(image, fdes, f), f)
                provenance, = PREVIOUS["flow"](caller)[0][ip]["rdx"]
                typ, callback = provenance
                require(typ == "address" and callback in fdes, "ambiguous element address")
                loads = [raw(a) for a in caller if a.mnemonic == "lea"
                         and a.operands[1].type == X86_OP_MEM and a.operands[1].mem.base == X86_REG_RIP
                         and a.address+a.size+a.operands[1].mem.disp == callback]
                require(loads, "unrecorded callback load")
                bindings.append([hex(f),hex(ip),hex(s),hex(i.address),hex(callback),loads])
    return dict(calls=indirect, contexts=bindings, cleanup=unwind, formatting_deferred=remaining)


def binary():
    image = IMAGE()
    require(sha(image.data) == SHA, "input")
    _, unwind = eh_frame_records(image.data)
    fdes = {r["start"]: r for r in unwind}
    require(len(fdes) == len(unwind) == 135313, "FDE count")
    del unwind
    with INVENTORY.open() as fp:
        rows = {int(r["start"],16): r for r in csv.DictReader(fp, delimiter="\t")
                if r["owner"] == "serialization"}
    require(len(rows) == 192 and sum(int(r["bytes"]) for r in rows.values()) == 101429,
            "inventory")
    for s, r in rows.items():
        require(fdes[s]["end"] == int(r["end"],16), "serialization FDE")
    edges, slots, words, gaps = incoming(image, fdes, set(rows) | set(ROUTE))
    require(not gaps, f"unbounded candidates {gaps}")
    first = [e for e in edges if e[-1] in rows]
    outside = {e[0] for e in first} - set(rows)
    print("Frontier", len(first), "edges", len(outside), "external caller extents", flush=True)
    detail = context(image, fdes, edges, words)
    indirect = dispatch(image, fdes, rows, first)
    print("Dispatch", len(indirect["calls"]), "sites", len(indirect["contexts"]), "contexts",flush=True)
    return image, fdes, rows, first, outside, dict(
        incoming=[[hex(s), hex(ip), b, op, hex(slot) if slot else "-", hex(t)]
                  for s,ip,b,op,slot,t in edges],
        got={hex(a):hex(b) for a,b in sorted(slots.items())},
        words={hex(a):hex(b) for a,b in sorted(words.items())},
        unregistered=detail, indirect=indirect)


def current(wanted, rows):
    """Read one registry shard at a time. Preserve just the chosen candidate keys."""
    index = json.loads((ROOT / "research/byte-windows.json").read_bytes())
    require(index["targets"]["node115"]["sha256"] == SHA, "registry identity")
    result = {}
    owned = set()

    def take(items):
        for w in items:
            if w["target"] != "node115":
                continue
            s = w["start"]
            if w["component"] == "serialization" and not w.get("dependency"):
                owned.add(s)
            if s in wanted:
                require(s not in result and w.get("comparison_mode") != "extent-mismatch",
                        f"ambiguous extent {s:#x}")
                result[s] = {k:w[k] for k in ("id", "component", "dependency", "end", "source",
                                                "target_body_sha256", "relocations") if w.get(k) is not None}
    take(index["windows"])
    for path in index["shards"]:
        take(json.loads((ROOT / path).read_bytes())["windows"])
    require(owned == set(rows), "registry serialization ownership changed")
    files = {r[k]["path"] for r in result.values() for k in ("source", "relocations") if k in r}
    return {"windows": {hex(s):r for s,r in sorted(result.items())},
            "pinned": {p:index["evidence_sha256"][p] for p in sorted(files)}}


def materialize(snapshot, fdes, image, wanted):
    selected = {int(k,16):w for k,w in snapshot["windows"].items()}
    require(set(selected) <= wanted, "unexpected snapshot window")
    records = {}
    for name, digest in snapshot["pinned"].items():
        path = (ROOT / name).resolve()
        require(path.is_relative_to(ROOT) and path.is_file(), "evidence path")
        require(sha(path.read_bytes()) == digest, f"source changed {name}")
    seen = {}
    data = {}
    for s, w in selected.items():
        end = w["end"]
        require(fdes[s]["end"] == end, "caller FDE changed")
        target = body(image, fdes, s)
        require(sha(target) == w["target_body_sha256"], "target body")
        ref = w["source"]
        name = ref["path"]
        require(name in snapshot["pinned"], "unpinned source")
        offset = ref.get("offset", 0)
        size = ref.get("length", end-s)
        if ref["encoding"] == "binary":
            with (ROOT / name).open("rb") as fp:
                fp.seek(offset)
                source = fp.read(size)
        else:
            require(ref["encoding"] == "hex", "bad source encoding")
            source = bytes.fromhex((ROOT / name).read_text(encoding="utf-8"))[offset:offset+size]
        require(len(source) == end-s and sha(source) == ref["body_sha256"], "source body")
        rel = []
        if "relocations" in w:
            path = w["relocations"]["path"]
            require(path in snapshot["pinned"], "unpinned relocation record")
            if path not in records:
                records[path] = json.loads((ROOT / path).read_bytes())
            rel = records[path]
            for key in w["relocations"]["pointer"]:
                rel = rel[key]
        counts = compare(source, target, rel)
        require(counts["relocation_qualified"], "residual mismatch")
        require(all(r.get("kind",r.get("type")) in (2,4,9) and not r.get("relaxation") for r in rel),
                "unexpected mask")
        state = "raw" if counts["raw_equal"] else "relocation-only"
        owner = w["component"] + ("/"+w["dependency"] if "dependency" in w else "")
        seen[s] = [owner, state, counts["raw_equal_bytes"], counts["relocation_bytes"],
                   ",".join(str(n) for n in counts["raw_difference_offsets"]) or "-", w["id"]]
        data[s] = (source, target, rel)
    return seen, data



def paired_callback(data):
    """Predict the two high row calls and the nested length-reader call from sibling sources."""
    def instruction(excerpt, start, ip):
        return next(i for i in decode(excerpt, start) if i.address == ip)

    def relocate(start, offsets, callee):
        src, _, records = data[start]
        code = bytearray(src)
        for off in offsets:
            match, = [r for r in records if r["offset"] == off]
            require((match["kind"],match["width"],match["addend"]) == (4,4,-4), "expected PLT32")
            call = instruction(src, start, start+off-1)
            require(call.mnemonic == "call" and call.imm_size == 4 and call.size == 5,
                    "not an E8 operand")
            struct.pack_into("<i", code, off, callee-start-off-4)
        return bytes(code)

    results = []
    for start, offsets, sibling, at, wrong in (
        (0x4e04cc0, (33,198), 0x4e05f10, 0x4e05f29, 0x232bd60),
        (0x5824b60, (26,), 0x5825670, 0x582568c, 0x2cd7ac0),
    ):
        # The sibling's source has already been placed in earlier packets.
        ref, check, _ = data[sibling]
        require(ref == check, "sibling has unresolved fields")
        provider = instruction(ref, sibling, at)
        dest, slot = call_target(provider, {})
        require(provider.mnemonic == "call" and slot is None and dest in data, "sibling binding")
        placed = relocate(start, offsets, dest)
        alternative = relocate(start, offsets, wrong)
        src, target, _ = data[start]
        require(placed == target and alternative != target, "copy-specific binding")
        results.append(dict(start=hex(start), bytes=len(src), provider_start=hex(sibling),
                            provider=raw(provider), destination=hex(dest), fields=list(offsets),
                            placed_sha256=sha(placed), rejected_copy=hex(wrong),
                            rejected_differences=[n for n,(a,b) in enumerate(zip(alternative,target)) if a!=b],
                            previous_differences=[n for n,(a,b) in enumerate(zip(src,target)) if a!=b],
                            placed_calls=[raw(instruction(placed,start,start+n-1)) for n in offsets]))
    return results



def deque(image, data):
    """Read the ordered operands from separate linked size models. Do not use the entry's fields."""
    def operands(start, code):
        out = []
        for i in decode(code,start):
            if i.mnemonic == "call" and i.operands[0].type == X86_OP_IMM:
                out.append((i.address-start+i.imm_offset,4,i.operands[0].imm,raw(i)))
            elif i.mnemonic in ("call","lea") and i.operands[-1].type == X86_OP_MEM:
                m = i.operands[-1].mem
                if m.base == X86_REG_RIP:
                    out.append((i.address-start+i.disp_offset, 9 if i.mnemonic=="call" else 2,
                                i.address+i.size+m.disp,raw(i)))
        return out

    providers = {}
    for sibling in (0x24e82a0,0x232d750,0x2455870,0x2455c00):
        ref, expected, _ = data[sibling]
        require(ref == expected, "size pass provider")
        providers[hex(sibling)] = operands(sibling,ref)
    # The two tree size passes have one additional location/panic pair.
    # Keep all the operands, and match the three direct calls plus the final pair.
    for sibling, seq in providers.items():
        if sibling in ("0x2455870", "0x2455c00"):
            require(len(seq) == 7 and [e[2] for e in seq[3:5]] == [0x642fbc0,0x64df830],
                    "tree-specific panic path")
        else:
            require(len(seq) == 5, "deque/vector shape")
    agreed, = {tuple((kind,addr) for _,kind,addr,_ in seq[:3]+seq[-2:]) for seq in providers.values()}
    require([k for k,_ in agreed] == [4,4,4,2,9], "size model fields")
    start = 0x24e8860
    src, target, rel = data[start]
    calls = operands(start,src)
    require(len(rel) == len(calls) == len(agreed), "size encoder field count")
    placed = bytearray(src)
    for row,(off,kind,_,_),(k,addr) in zip(rel,calls,agreed):
        require(kind == k == row["kind"] and row["offset"] == off and row["addend"] == -4
                and src[off:off+4] == bytes(4), "zero compiler PC-relative field")
        struct.pack_into("<i",placed,off,addr-start-off-4)
    require(placed == target, "deque size prediction")
    loc = image.location(agreed[-2][1])
    require(loc == ("z_forks/bincode-fork/src/enc/write.rs",78,9), "overflow location")
    require(image.relative[agreed[-1][1]] == 0x1681da0, "overflow import")
    require(image.location(0x6440bd8) == loc, "twin Location")
    wrong = bytearray(placed)
    struct.pack_into("<i",wrong,526,0x6440bd8-start-530)
    require(wrong != target, "same Location, different address")
    return {"providers":providers, "placed":operands(start,bytes(placed)), "sha256":sha(placed),
            "location":loc, "rejected_location":"0x6440bd8", "panic_target":"0x1681da0"}


def controls(image, fdes, first, data):
    """Bypass digest checks. Test target instructions and registry comparator independently."""
    rejected = []

    def test(label, ok):
        require(bool(ok), f"accepted control {label}")
        rejected.append(label)

    for op, label in (("call","direct"), ("got","GOT")):
        s, ip, b, _, slot, dst = next(e for e in first if bool(e[4]) == (op == "got"))
        broken = bytearray.fromhex(b)
        broken[-4] ^= 1
        ins, = decode(bytes(broken), ip)
        test(label, call_target(ins, image.relative)[0] != dst)
    start = 0x5824570
    damaged = bytearray(body(image, fdes, start))
    damaged[0x5824585-start] ^= 8
    changed = decode(bytes(damaged), start)
    try:
        stack_callback(changed, PREVIOUS["flow"](changed)[0], next(i for i in changed if i.address == 0x58246b4))
    except ValueError as e:
        test("spill", str(e) == "callback spill overwritten")
    else:
        raise ValueError("accepted shifted spill")
    start = 0x2aa0ec0
    entry = fdes[start]["lsda"]

    class Shifted:
        def read(self, section, at, size):
            result = bytearray(image.read(section, at, size))
            require(at == entry and result[7] == 0x9c, "LSDA mutation position")
            result[7] ^= 1
            return bytes(result)
    try:
        exception_release(Shifted(), fdes, start, decode(body(image, fdes, start),start))
    except ValueError as e:
        test("landing pad", str(e) == "drop LSDA")
    else:
        raise ValueError("accepted shifted landing pad")
    for label in ("saved register", "indirect call register"):
        s = 0x232be90
        code = bytearray(body(image, fdes, s))
        ins = decode(bytes(code), s)
        site = next(i for i in ins if i.address == 0x232c007)
        if label == "saved register":
            save = next(i for i in ins if i.mnemonic=="mov" and i.op_str=="r14, rdx")
            offset = save.address + save.size - 1
            code[offset-s] ^= 8
        else:
            code[site.address + site.size - 1 - s] ^= 1
        altered = decode(bytes(code), s)
        incoming = PREVIOUS["flow"](altered)[0][site.address]
        target = next(i for i in altered if i.address == site.address)
        test(label, incoming[target.op_str] != {("input","rdx")})
    src, target, rel = data[0x24e8860]
    mutated = bytes([src[0]^1])+src[1:]
    test("unmasked opcode", not compare(mutated, target, rel)["relocation_qualified"])
    test("removed relocation", not compare(src, target, [])["relocation_qualified"])
    return rejected


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--record", action="store_true")
    parser.add_argument("--live", action="store_true", help="also compare current registry to the pinned selection")
    opts = parser.parse_args()
    print("RE-005-i3907-pair23-B-incoming static node #115", SHA)
    image, fdes, rows, edges, outside, result = binary()
    callsites = result["indirect"]["contexts"]
    callbacks = {int(r[4],16) for r in callsites}
    wanted = set(rows) | outside | LEADS | callbacks | {0x5a8e7c0,0x635de30}
    snap = HERE / "selection.json"
    frozen = current(wanted, rows) if opts.record else json.loads(snap.read_text(encoding="utf-8"))
    if opts.live:
        require(frozen == current(wanted, rows), "registry snapshot drift")
    seen, data = materialize(frozen, fdes, image, wanted)
    with gzip.open(PACKETS / "RE-001-node115-function-owners/owners.tsv.gz","rt") as fp:
        owners = {int(r["start_va"],16):r for r in csv.DictReader(fp,delimiter="\t")
                  if int(r["start_va"],16) in wanted-set(seen)}
    require(outside-set(seen) == set(ROUTE), "unregistered caller set")
    lines = ["start\tend\tbytes\tfde\tsets\towner\tstate\traw_equal_bytes\tmask_bytes\tdifference_offsets\twindow_or_owner_rule"]
    groups = {"serialization":set(rows), "external":outside, "issue":LEADS, "callback":callbacks,
              "release":{0x5a8e7c0,0x635de30}}
    for s in sorted(wanted):
        entry = fdes[s]
        size = entry["end"]-s
        sets = ",".join(k for k,v in groups.items() if s in v)
        comparison = seen.get(s)
        if comparison is None:
            r = owners[s]
            require(int(r["end_va"],16) == entry["end"], "owner extent")
            comparison = [ROUTE.get(s,r["owner"]), "unregistered", "-", "-", "-",
                          "/".join([r["owner"],r["class"],r["rule"]])]
        lines.append("\t".join(map(str,[hex(s),hex(entry["end"]),size,hex(entry["fde"]),sets,*comparison])))
    result["counts"] = {}
    for name, sset in groups.items():
        stats = defaultdict(lambda:[0,0])
        for s in sorted(sset):
            state = seen[s][1] if s in seen else "unregistered"
            stats[state][0] += 1
            stats[state][1] += fdes[s]["end"]-s
        result["counts"][name] = stats
        print(name, dict(stats))
    result["paired_placement"] = paired_callback(data)
    for linked in result["paired_placement"]:
        print("Separate sibling placement", linked["start"], "->", linked["destination"],
              "bytes equal", linked["bytes"], "wrong copy rejected", linked["rejected_copy"])
    result["deque"] = deque(image,data)
    print("Separate deque placement: 536 bytes equal, four providers agree, duplicate Location rejected")
    result["controls"] = controls(image,fdes,edges,data)
    print("Rejected", ", ".join(result["controls"]))
    result["target"] = SHA
    result["inventory_sha256"] = sha(INVENTORY.read_bytes())
    encodings = {"comparisons.tsv":"\n".join(lines)+"\n",
                 "observations.json":json.dumps(result,sort_keys=True,separators=(",",":"))+"\n",
                 "selection.json":json.dumps(frozen,sort_keys=True,separators=(",",":"))+"\n"}
    for name, text in encodings.items():
        path = HERE/name
        if opts.record:
            path.write_text(text, encoding="utf-8")
        require(path.read_text(encoding="utf-8") == text, "different "+name)
        print(sha(text.encode()), name)
    print("PASS, static only. No change to the identity gate.")


if __name__ == "__main__":
    main()
