"""RE-009 #3910. Independently place the two Storage cleanup families for node #115."""
import argparse
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
from copy import copy
import json
from pathlib import Path
import re
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, digest, require
import unwind_compare_115 as unwind

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
MD.detail = True


def only(choices, role):
    choices = set(choices)
    require(len(choices) == 1, f"{role}: {len(choices)} candidates")
    return choices.pop()


def nearest(choices, anchor):
    scores = {p: abs(anchor-p) for p in choices}
    low = min(scores.values())
    return only((p for p in scores if scores[p] == low), "ambiguous locality")


def section(im, name):
    s = im.secs[name]
    return bytes(im.data[s["offset"]:s["offset"]+s["size"]])


def read(im, name, pc, size):
    pos = im._offset(name, pc)
    require(im._offset(name, pc+size-1) == pos+size-1, name)
    return bytes(im.data[pos:pos+size])


def decode(raw, pc):
    ins = {i.address-pc: i for i in MD.disasm(raw, pc)}
    require(sum(i.size for i in ins.values()) == len(raw), f"full decode {pc:#x}")
    return ins


def operand(i):
    if i.bytes[0] in (0xe8, 0xe9) and i.size == 5:
        return i.operands[0].imm
    require(i.disp_size == 4 and "[rip" in i.op_str, f"RIP reference at {i.address:#x}")
    return i.address+i.size+i.disp


def shape(raw, pos):
    buf = bytearray(raw)
    for p in pos:
        require(0 <= p <= len(buf)-4, "field overrun")
        buf[p:p+4] = bytes(4)
    return bytes(buf)


def template(raw, fields):
    require(canonical(raw, fields) == raw, "nonzero compiler field")
    return dict(raw=raw, fields=fields)


def canonical(raw, fields):
    return shape(raw, [f[0] for f in fields])


def mask(fields):
    return [dict(offset=p, width=4, kind=k, addend=a) for p, k, a, _ in fields]


def check_fields(raw, fields):
    ins = decode(raw, 0)
    kinds = {}
    for off, i in ins.items():
        if i.bytes[0] in (0xe8, 0xe9) and i.size == 5:
            kinds[off+1] = 4
        elif i.disp_size == 4 and "[rip" in i.op_str:
            kinds[off+i.disp_offset] = 2 if i.mnemonic == "lea" or i.op_str.startswith("eax, dword ptr [rip") else 9
    used = set()
    for p, kind, add, symbol in fields:
        require(kind == kinds.get(p) and used.isdisjoint(range(p, p+4)), f"invalid operand {symbol} + {p}")
        require(symbol and (add == -4 or (add == 20 and "BUILD_MODE" in symbol)), "RELA")
        used.update(range(p, p+4))


def compiler(fresh=None):
    spec = json.loads((HERE / "compiler.json").read_text())
    for path, sha in spec["inputs"].items():
        require(digest((ROOT / path).read_bytes()) == sha, f"input changed {path}")
    owner = json.loads((HERE / "owner.json").read_text())
    def stable_symbol(name):
        return re.sub(r"17h[0-9a-f]{16}E|\.llvm\.\d+|(?<=anon\.)[0-9a-f]{32}", "", name)

    for path in [HERE / "fresh-owner.json"] + ([Path(fresh)] if fresh else []):
        new = json.loads(path.read_text())
        require(set(new) == set(owner), "owner classes")
        for j, old in owner.items():
            other = new[j]
            require(old["raw"] == other["raw"] and
                    stable_symbol(old["symbol"]) == stable_symbol(other["symbol"]) and
                    [f[:3] for f in old["fields"]] == [f[:3] for f in other["fields"]] and
                    [stable_symbol(f[3]) for f in old["fields"]] ==
                    [stable_symbol(f[3]) for f in other["fields"]],
                    "independently rebuilt owner")
    rows = []
    for j, row in enumerate(spec["sections"]):
        off = row["offset"]
        raw = bytes.fromhex((ROOT / row["capture"]).read_text())[off:off+row["size"]]
        fields = row["fields"]
        require(len(raw) == row["size"], "compiler length")
        if str(j) in owner:
            obj = owner[str(j)]
            require([v[:3] for v in fields] == [v[:3] for v in obj["fields"]] and
                    canonical(raw, fields).hex() == obj["raw"], "owner section drift")
            raw = bytes.fromhex(obj["raw"])
            fields = obj["fields"]
        check_fields(raw, fields)
        rows.append(template(raw, fields) | {"pc": row["pc"]})
    require(len({r["pc"] for r in rows}) == len(rows) == 46 and
            sum(len(r["fields"]) for r in rows) == 257 and not rows[0]["fields"], "scope")
    return rows, spec["shared"]


def redact(im, rows, fill):
    """Unwind metadata is used only to erase, never to supply a prediction."""
    other = copy(im)
    held = {r["pc"] for r in rows}
    other.fdes = {a: v for a, v in im.fdes.items() if a not in held}
    other.data = bytearray(im.data)
    other._frames = {}
    starts = sorted(im.fdes)
    base = im.secs[".eh_frame_hdr"]["address"]
    for row in rows:
        pc = row["pc"]
        f = im.fdes[pc]
        entry = base+12+8*bisect_left(starts, pc)
        erase = [(".text", pc, len(row["raw"])), (".eh_frame_hdr", entry, 8),
                 (".eh_frame", f["fde"], len(im._record_bytes(f["fde"])))]
        if f["lsda"] is not None:
            erase.append((".gcc_except_table", f["lsda"], len(im.frame(pc)["lsda"])))
        for name, a, n in erase:
            off = im._offset(name, a)
            other.data[off:off+n] = bytes([fill])*n
    return other


class Evidence:
    """All linked reads go through the redacted image."""
    def __init__(self, im, rows):
        self.im, self.rows = im, rows
        self.pc = [v["pc"] for v in rows]
        self.record = {}
        self.bind = [dict() for _ in rows]
        self.ins = {}
        self.size = defaultdict(list)
        for p, f in im.fdes.items():
            self.size[f["end"]-p].append(p)
        self.ranges = sorted(im.fdes)
        self.slots = defaultdict(list)
        self.got = defaultdict(list)
        self.reads = {}
        for p, dest in im.slots.items():
            if dest.startswith("0x"):
                va = int(dest, 16)
                self.slots[va].append(p)
                if self.contains(".got", p):
                    self.got[va].append(p)

    def contains(self, name, a):
        sec = self.im.secs[name]
        return sec["address"] <= a < sec["address"]+sec["size"]

    def code(self, a):
        require(a in self.im.fdes and a not in self.pc, f"withheld or invalid {a:#x}")
        return read(self.im, ".text", a, self.im.fdes[a]["end"]-a)

    def get(self, a, n=None):
        if a not in self.ins:
            raw = self.code(a)
            self.ins[a] = decode(raw, a)
            self.reads[hex(a)] = dict(size=len(raw), sha256=digest(raw))
        require(n is None or self.reads[hex(a)]["size"] == n, f"FDE length {a:#x}")
        return self.ins[a]

    def edge(self, a, offset):
        return operand(self.get(a)[offset])

    def word(self, a):
        if a in self.im.slots:
            return int(self.im.slots[a], 16)
        return struct.unpack("<Q", read(self.im, ".data.rel.ro", a, 8))[0]

    def slot(self, dest):
        return only(self.got[dest], f"GOT for {dest:#x}")

    def matches(self, raw, offsets):
        ref = shape(raw, offsets)
        return sorted(a for a in self.size[len(raw)] if shape(self.code(a), offsets) == ref)

    def variants(self, j):
        row = self.rows[j]
        pos = [v[0] for v in row["fields"]]
        found = self.matches(row["raw"], pos)
        self.record[f"variants_{j}"] = found
        return found

    def peer(self, obj):
        raw = bytes.fromhex(obj["text"])
        return self.matches(raw, [v["offset"] for v in obj["fields"]])

    def field(self, a, pos):
        return only((operand(i) for o, i in self.get(a).items()
                     if o+i.size == pos+4 and i.size >= 5), f"field {a:#x}+{pos}")

    def set(self, j, values):
        require(all(p not in self.bind[j] for p in values), "duplicate resolution")
        self.bind[j].update(values)

    def literal(self, value):
        ro = self.im.secs[".rodata"]
        data = section(self.im, ".rodata")
        return only((m.start()+ro["address"] for m in re.finditer(re.escape(value), data)),
                    str(value))

    def incoming(self, candidates):
        """Find direct calls and tail branches to a small set after removing every subject."""
        hits = {a: [] for a in candidates}
        start = self.im.secs[".text"]["address"]
        text = section(self.im, ".text")
        for op in (b"\xe8", b"\xe9"):
            p = text.find(op)
            while 0 <= p <= len(text)-5:
                dest = start+p+5+struct.unpack_from("<i", text, p+1)[0]
                if dest in hits:
                    f = self.ranges[bisect_right(self.ranges, start+p)-1]
                    if start+p < self.im.fdes[f]["end"]:
                        i = self.get(f).get(start+p-f)
                        if i and i.bytes[0] == op[0] and i.size == 5:
                            hits[dest].append([f, start+p-f])
                p = text.find(op, p+1)
        return hits


def owner_peers(e):
    objects = json.loads((ROOT / "research/work-items/RE-009-i3910-owned-placement/objects.json").read_text())
    anchors = {}
    for obj in objects:
        tag = obj["name"]
        size = len(obj["text"])//2
        if tag == "dir-lifetime":
            tag = "directory" if size == 1401 else "inner"
        found = e.peer({"text": obj["text"], "fields": obj["relas"]})
        if tag == "evm-hub-owners":
            # Two codegen copies. Match the copy in the same open/constructor unit.
            anchors["owners-candidates"] = found
        else:
            anchors[tag] = only(found, tag)
            e.get(anchors[tag], size)
        if tag == "core-open":
            spec = only((f["symbol"] for f in obj["relas"] if f["offset"] == 830), "CString")
            require("CString3newRSh" in spec, "path conversion")
    anchors["owners"] = nearest(anchors["owners-candidates"], anchors["app"])
    e.record["source_matches"] = anchors
    return anchors


def shared_bindings(e, shared, owners):
    im = e.im
    linked = {sym: w["witness_start"] for sym, w in shared.items()}
    # The two CString specializations have the same shape. A disjoint core-open
    # object has a named RSh operand, leaving the other implementation for Re.
    byte_slot = e.field(owners["core-open"], 830)
    byte_impl = e.word(byte_slot)
    aliases = e.matches(e.code(byte_impl),
                        [o+i.disp_offset for o, i in e.get(byte_impl, 378).items()
                         if "[rip" in i.op_str])
    require(len(aliases) == 2 and byte_impl in aliases, "CString pair")
    for j in (39, 40):
        for _, _, _, sym in e.rows[j]["fields"]:
            if "CString3newRSh" in sym:
                linked[sym] = byte_impl
            elif "CString3newRe" in sym:
                linked[sym] = only(set(aliases)-{byte_impl}, "str CString")
            elif "9Utf8Error" in sym:
                linked[sym] = 0x1689220
            elif "converts9from_utf8" in sym:
                linked[sym] = 0x16815e0
    # Verify named external anchors against prior disjoint compiler-backed
    # coverage. Two have other unresolved fields, kept explicit in external.json.
    anchors = json.loads((HERE / "external.json").read_text())
    require({m["pc"] for m in anchors} == set(linked.values()), "external anchor set")
    for meta in anchors:
        src = meta["source"]
        require(src["encoding"] == "binary", "external source format")
        pos = src["offset"]
        code = (ROOT / src["path"]).read_bytes()[pos:pos+meta["size"]]
        require(digest(code) == src["body_sha256"] and
                compare(code, e.code(meta["pc"]), meta["mask"])["relocation_qualified"],
                f"external helper {meta['id']}")
    got = {}
    for sym, addr in linked.items():
        e.get(addr)
        got[sym] = e.slot(addr)
    names = [v[0] for v in im._symtab(".dynsym", ".dynstr")]
    dyn = list(struct.iter_unpack("<QQq", section(im, ".rela.dyn")))
    for name in ("strlen", "free", "memcpy"):
        got[name] = only((p for p, info, add in dyn if info & 0xffffffff == 6 and
                          names[info >> 32] == name and not add and e.contains(".got", p)), name)
    resume = only((p for p, info, add in struct.iter_unpack("<QQq", section(im, ".rela.plt"))
                   if info & 0xffffffff == 7 and names[info >> 32] == "_Unwind_Resume"
                   and not add), "resume jump slot")
    plt = MD.disasm(section(im, ".plt"), im.secs[".plt"]["address"])
    got["_Unwind_Resume"] = only((i.address for i in plt if i.bytes[:2] == b"\xff\x25" and
                                  operand(i) == resume), "resume stub")
    require(len(got) == 21, "shared binding count")
    e.record.update(shared=linked, slots=got, resume_slot=resume, cstring_pair=aliases)
    for j, row in enumerate(e.rows):
        for p, k, _, s in row["fields"]:
            if s in got:
                require(k == (4 if s == "_Unwind_Resume" else 9), "import relocation")
                e.set(j, {p: got[s]})
    return got


def display(e):
    # write_str and write_char are adjacent vtable members. Use the reserve
    # helper from the former, validating the shared String layout.
    tables = {}
    for j in (1, 2, 3, 4):
        t = only(e.slots[e.pc[j]], "String::write_char vtable")-32
        tables[j] = t
        require([e.word(t+x) for x in (8, 16, 32)] == [24, 8, e.pc[j]], "String layout")
        writer = e.word(t+24)
        e.get(writer, 108)
        reserve = e.edge(writer, 0x5e)
        e.get(reserve, 142)
        e.set(j, {113: reserve})
    for j in (18, 21):
        choices = {e.word(p-16): p-40 for p in e.slots[e.pc[j]]}
        table = choices[nearest(choices, e.pc[j])]
        require(table in tables.values() and e.word(table+40) == e.pc[j], "fmt self entry")
        e.set(j, {9: table})
        e.record[f"write_fmt_{j}"] = choices
    require(e.edge(0x1696b90, 0x44) == e.bind[18][9], "marker vtable")
    # Three distinct Error literals. Use the same codegen unit's neighboring
    # references and exact literal adjacency, never a field in the formatter.
    display_msg = e.edge(0x1696b90, 0x11e)
    require(read(e.im, ".rodata", display_msg, 15) == b"a Display imple", "Display message")
    try_from = e.edge(0x43cce10, 0x20)
    require(read(e.im, ".rodata", try_from, 15) == b"TryFromIntError", "integer conversion")
    aliases = [e.field(x, 14) for x in e.variants(19)]
    require(sum(read(e.im, ".rodata", x-15, 15) == b"TryFromIntError" for x in aliases) == 9,
            "Error adjacency controls")
    repeated = Counter(operand(i) for i in e.get(0x5a758f0).values() if "[rip" in i.op_str)
    repeated_error = only((p for p, count in repeated.items() if count > 1 and
                           e.contains(".rodata", p) and
                           read(e.im, ".rodata", p, 5) == b"Error"), "repeated Error")
    for j, literal in ((19, display_msg-5), (20, try_from+15), (22, repeated_error)):
        require(read(e.im, ".rodata", literal, 5) == b"Error" and literal not in aliases,
                "distinct Error")
        e.set(j, {14: literal})
    e.record["string_tables"] = tables
    e.record["error_cross_references"] = repeated[repeated_error]


def properties(e, got):
    path = ROOT / "research/work-items/RE-009-i3910-props-link/objects.json"
    objects = json.loads(path.read_text())["functions"]
    found = {key: e.peer(objects["rocks08:"+key]) for key in ("15", "21", "45", "56")}
    collect = only(found["15"], "property collector")
    dying = only(found["45"], "property dying_next")
    drop = only(found["56"], "property map drop")
    require(e.edge(drop, 0x61) == e.edge(drop, 0x86) == dying, "map cleanup navigator")
    outer = 0x1694600
    e.get(outer, 1188)
    require(e.edge(outer, 0xed) == dying, "property iterator navigator")
    a, b = e.edge(outer, 0x486), e.edge(outer, 0x495)
    path = e.word(a)
    require(read(e.im, ".rodata", path, e.word(a+8)).endswith(b"btree/navigate.rs"),
            "navigation Location")
    locations = {}
    for off in range(a-24, b+1, 24):
        require(e.word(off) == path and e.word(off+8) == e.word(a+8), "Location file/length")
        line_col = e.word(off+16)
        locations[line_col & 0xffffffff, line_col >> 32] = off
    require(locations == {(161, 36): a-24, (600, 48): a, (534, 47): a+24, (198, 39): b},
            "four contiguous source locations")
    # 11 entries, 16-byte key + 24-byte value, parent and two u16 fields,
    # then a 12-pointer array in an internal node.
    leaf = (11*(16+24)+8+4+7) & ~7
    inner = leaf+12*8
    def navigator(pc):
        ins = e.get(pc)
        return (0x19 in ins and ins[0x19].disp == leaf-6 and
                ins[0x2d].op_str == f"r13d, {leaf:#x}" and ins[0x5b].op_str == f"esi, {inner:#x}"
                and e.edge(pc, 0x33) == got["_rjem_sdallocx"])
    deallocate = only((p for p in e.size[366] if abs(p-dying) < 0x10000 and navigator(p)),
                      "deallocating_next")
    calls = e.incoming(found["21"]+[collect, deallocate])
    vec = only((p for p in found["21"] if not calls[p]), "unclaimed String Vec")
    require(not calls[collect] and not calls[deallocate], "property helpers already reached")
    e.record.update(property_matches=found, property_other_callers=calls,
                    property_locations={f"{k[0]}:{k[1]}": v for k, v in locations.items()})
    e.set(13, {156: e.pc[36], 215: e.pc[37]})
    e.set(17, {251: e.pc[40], 404: vec})
    e.set(36, {472: collect, 588: locations[534, 47], 603: locations[161, 36]})
    for j, first, second, loc, tail in ((14, 270, 560, 1008, 1069), (15, 367, 651, 1237, None),
                                        (16, 286, 576, 1036, 1085), (37, 286, 577, 1052, 1101)):
        e.set(j, {first: dying, second: deallocate, loc: a, loc+15: b})
        if tail:
            e.set(j, {tail: drop})
    for j, p, message in ((39, 150, b"Failed to convert path to CString: "),
                          (40, 177, b"Failed to convert property value to string: "),
                          (40, 246, b"Failed to convert property name to CString: ")):
        e.set(j, {p: e.literal(bytes([len(message)])+message+b"\xc0\0")})


def slot_calls(e, candidates):
    """Outside indirect calls/jumps directly through selected GOT slots."""
    start = e.im.secs[".text"]["address"]
    text = section(e.im, ".text")
    calls = {x: [] for x in candidates}
    for m in re.finditer(rb"(?=\xff[\x15\x25])", text):
        off = m.start()
        slot = start+off+6+struct.unpack_from("<i", text, off+2)[0]
        if slot not in calls:
            continue
        a = e.ranges[bisect_right(e.ranges, start+off)-1]
        if start+off < e.im.fdes[a]["end"]:
            i = e.get(a).get(start+off-a)
            if i and i.mnemonic in ("call", "jmp") and operand(i) == slot:
                calls[slot].append([a, start+off-a])
    return calls


def sort_slot(e, dirs, directory, database):
    # Shared Vec destruction does not require shared comparator specialization.
    # Classify each driftsort by the Arc reached through its own unwind path.
    control = e.word(e.field(dirs, 313))
    pos = [117, 144, 201, 228, 260, 280, 288, 294]
    kinds = {}
    for p in e.matches(e.code(control), pos):
        vec = e.field(p, 280)
        require(vec in e.record["vector_other_callers"], "sort Vec")
        kinds[e.slot(p)] = e.field(vec, 52)
    require(Counter(kinds.values()) == Counter({directory: 2, database: 2}), "sort families")
    calls = slot_calls(e, kinds)
    selected = only((p for p in calls if not calls[p]), "unused sort helper")
    require(kinds[selected] == directory and e.field(dirs, 313) != selected,
            "two distinct directory comparators")
    e.record.update(sort_slots=kinds, sort_other_callers=calls)
    return selected


def owner_formatter(e, owners, got):
    # Enumerate all complete String::fmt bodies with the same Formatter dispatch.
    # Find the closest preceding-call destinations among functions that take
    # their address and then call format_inner. No test of subject bytes or hash.
    control = only((e.edge(owners["app"], 0x4d), e.edge(0x1692ab0, 0x4f)), "String::fmt")
    e.get(control, 20)
    fmt = [a for a in e.matches(e.code(control), [16])
           if e.field(a, 16) == e.field(control, 16)]
    inner = only((p for name, p in got.items() if "format_inner" in name), "format_inner")
    text = section(e.im, ".text")
    start = e.im.secs[".text"]["address"]
    sites = defaultdict(set)
    candidates = set(fmt)
    for m in re.finditer(rb"(?=[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d])", text):
        off = m.start()
        dest = start+off+7+struct.unpack_from("<i", text, off+3)[0]
        if dest not in candidates:
            continue
        a = e.ranges[bisect_right(e.ranges, start+off)-1]
        if start+off >= e.im.fdes[a]["end"]:
            continue
        instructions = e.get(a)
        pos = start+off-a
        if pos not in instructions or instructions[pos].mnemonic != "lea":
            continue
        if not any(o > pos and i.mnemonic == "call" and "[rip" in i.op_str and operand(i) == inner
                   for o, i in instructions.items()):
            continue
        for o, i in instructions.items():
            if o < pos and i.bytes[0] == 0xe8 and operand(i) in e.im.fdes:
                sites[operand(i)].add((a, o, pos, dest))
    first = only((nearest(sites, e.pc[j]) for j in (43, 45)), "common producer unit")
    chosen = only((t[3] for t in sites[first]), "formatter consensus")
    require(len(sites[first]) == 2 and chosen == nearest(fmt, e.pc[9]) and
            e.edge(owners["preflight-evm"], 0xb1) == nearest(fmt, e.pc[38]),
            "producer, fold and separate EVM locality")
    e.record["owner_display"] = dict(implementations=fmt, address_count=len(sites),
                                      nearest=first, witnesses=sorted(sites[first]),
                                      second={j: nearest(set(sites)-{first}, e.pc[j])
                                              for j in (43, 45)}, app_control=control)
    return chosen


def collectors(e, owners, got):
    core = owners["core-hub"]
    evm = owners["evm-hub"]
    dirs = e.edge(owners["owners"], 0x88)
    db = e.edge(core, 0x12d)
    same = e.variants(44)
    require(dirs in same and db in same and dirs != db, "370-byte collector copies")
    require(e.edge(dirs, 0x13) == e.pc[45] and e.edge(db, 0x13) == e.pc[8] and
            e.edge(owners["app"], 0xfb) == e.pc[44] and e.edge(evm, 0x119) == e.pc[38],
            "public constructor edges")
    require(e.edge(core, 0x22a) == e.pc[5] and e.edge(core, 0x33f) == e.pc[7] and
            e.edge(core, 0x381) == e.pc[27] and e.edge(core, 0x39c) == e.pc[26] and
            e.edge(evm, 0x421) == e.pc[11], "map and partial map cleanups")
    e.set(26, {41: e.edge(core, 0x22a)})
    e.set(27, {42: e.edge(core, 0x33f)})
    hub = ROOT / "research/work-items/RE-009-i3910-hub-link/compiler.json"
    vector = json.loads(hub.read_text())["templates"]["vector"]
    group = e.peer(vector | {"text": vector["raw"]})
    incoming = e.incoming(group)
    def slot(parent, normal, unwind):
        vec = only((e.edge(parent, k) for k in (normal, unwind)), "vector cleanup")
        require(vec in group, "240-byte vector")
        return e.field(vec, 52)
    directory = slot(dirs, 0x14a, 0x15f)
    database = slot(db, 0x14a, 0x15f)
    require(slot(evm, 0x404, 0x44a) == database != directory and
            e.word(directory) == e.pc[6], "distinct Arc specializations")
    slow = e.word(database)
    e.get(slow, 409)
    require(e.edge(slow, 0x93) == e.edge(slow, 0x162) == directory,
            "database releases owned directory")
    orphan = [a for a in group if not incoming[a]]
    require(len(orphan) == 2, "two remaining vector destructors")
    def unclaimed(arc):
        return only((a for a in orphan if e.field(a, 52) == arc), "unclaimed vector by Arc")
    e.record.update(arc_slots=dict(directory=directory, database=database),
                    vector_other_callers=incoming)
    e.set(8, {160: e.pc[9], 219: unclaimed(database)})
    # Share the directory graph except the producer and distinct sort specialization.
    e.set(44, {20: e.pc[43], 313: sort_slot(e, dirs, directory, database)})
    for p, _, _, _ in e.rows[44]["fields"]:
        if p not in (20, 313):
            dest = e.field(dirs, p)
            if p in e.bind[44]:
                require(dest == e.bind[44][p], "collector import")
            else:
                e.set(44, {p: dest})
    format_str = owner_formatter(e, owners, got)
    shard = e.edge(0x1692ca0, 0x12f)
    e.get(e.word(shard), 78)
    sep = only((e.edge(0x1692ca0, 0x13b), e.edge(0x1692ab0, 0x71)), "slash format")
    require(read(e.im, ".rodata", sep, 5) == b"\xc0\x01/\xc0\0", "slash literal")
    for j, display, arg, literal, new, cleanup in ((43, 226, 248, 263, 283, 382),
                                                 (45, 88, 110, 122, 149, 270)):
        e.set(j, {display: format_str, arg: shard, literal: sep,
                  new: e.slot(owners["directory"]), cleanup: unclaimed(directory)})
    # Cross-check every arm of the core and EVM bulk trees.
    for bulk, into, option, guard in ((e.edge(db, 0xb5), 10, 31, 32),
                                       (e.edge(evm, 0x1d3), 12, 34, 35)):
        e.get(bulk, 1733)
        require([e.edge(bulk, x) for x in (0x377, 0x655, 0x6b0)] ==
                [e.pc[k] for k in (into, option, guard)], "bulk cleanup triad")
        e.set(into, {45: database})
        e.set(option, {27: database})
        e.set(guard, {12: e.pc[into], 53: database, 72: e.pc[option]})
    bulk = e.edge(dirs, 0xb5)
    e.get(bulk, 1733)
    partial = e.edge(bulk, 0x6b0)
    require(e.edge(bulk, 0x655) == e.pc[42] == e.edge(partial, 0x47) and
            e.field(partial, 53) == directory, "directory option")
    e.set(42, {27: directory})
    return database, directory


def hub_cleanup(e, owners, database, directory):
    inner = owners["inner"]
    singletons = e.variants(23)
    singleton = only((e.field(p, 9) for p in singletons), "singleton drop slot")
    require(len(singletons) == 29 and singleton == e.edge(inner, 0x32) and
            e.edge(inner, 0xbb) == e.pc[23], "singleton consensus")
    for j in (23, 29):
        e.set(j, {9: singleton})
    cell = e.edge(inner, 0x5f)
    require(cell+24 == e.edge(inner, 0xc) == e.edge(inner, 0x72), "Once state")
    other = nearest(singletons+[e.pc[23], e.pc[29]], e.pc[6])
    require(other == e.pc[29], "local Singleton drop")
    e.set(6, {14: cell, 52: singleton, 127: cell, 146: cell, 153: e.edge(inner, 0x79),
              160: e.edge(inner, 0x80), 214: other})
    table = e.variants(24)
    require(len(table) == 6 and only((e.field(x, 44) for x in table), "Table Arc") == database,
            "Table destructor consensus")
    for j, router in ((24, 0x3d4c7c0), (25, 0x57c58d0)):
        e.get(router, 1056)
        require(e.edge(router, 0x3e2) == e.pc[j], "Table caller")
        e.set(j, {44: database})
    # ArcInner<Database> is a different path from the shared Arc::drop_slow.
    fold = ROOT / "research/work-items/RE-009-node115-native-hub-fold/rebuilt.hex"
    text = bytes.fromhex(fold.read_text())
    pos = [20, 30, 38, 59, 94, 124, 161, 189, 197, 218, 227, 235, 269, 299, 327, 335, 341, 347]
    obj = text[7395:7395+351]
    require(obj == text[10936:10936+351] == shape(obj, pos), "unlinked ArcInner agreement")
    drops = e.matches(obj, pos)
    require(len(drops) == 2 and not any(e.incoming(drops).values()), "ArcInner sites")
    e.record["temporary_drops"] = drops
    for j, origin, a, b in ((9, "core-open", 143, 425), (38, "evm-open", 61, 314)):
        entry = owners[origin]
        chosen = nearest(drops, e.pc[j])
        require(chosen == nearest(drops, entry) and
                e.edge(chosen, 0x9f) == e.edge(chosen, 0x145) == directory,
                "ArcInner and open unit")
        require(e.edge(chosen, 0x13) == e.edge(e.word(database), 0x13) and
                e.edge(chosen, 0x1c) == e.edge(e.word(database), 0x1c), "map clear and close")
        e.set(j, {a: entry, b: chosen})


def maps(e, owners, database, directory):
    copies = e.variants(5)
    def parent(guard):
        a = only((p for p in copies if e.field(p, 196) == e.pc[guard]), "paired guard")
        require(e.field(a, 98) == e.field(a, 135), "two dying_next edges")
        return e.field(a, 98), e.field(a, 114)
    nav, arc = parent(33)
    partial = e.edge(owners["evm-hub"], 0x45f)
    require(arc == database == e.edge(partial, 0x88) and
            nav == e.edge(partial, 0x7a) == e.edge(partial, 0xa6) and
            e.edge(partial, 0xe3) == e.pc[33], "EVM partial map")
    third, third_arc = parent(41)
    require(third_arc not in (database, directory) and third != nav, "different specialization")
    e.set(41, {21: third, 38: third_arc, 71: third})
    # Infer the core shard navigator from disjoint copies of the same layout.
    fields = [o+i.disp_offset for o, i in e.get(nav, 834).items() if "[rip" in i.op_str]
    navs = e.matches(e.code(nav), fields)
    e.record["shard_navigators"] = navs
    require(len(navs) == 3, "shard navigator copies")
    require({e.field(a, 114) for a in copies if e.field(a, 98) == nav} ==
            {directory, database}, "shared navigation across Arc pointees")
    for j, guard, slot in ((5, 28, directory), (7, 30, database), (11, 33, database)):
        chosen = nearest(navs, e.pc[j])
        require(chosen == nearest(navs, e.pc[guard]) and ((chosen == nav) == (j == 11)),
                "navigation unit agreement")
        require(e.rows[j]["fields"][1][-1] == e.rows[guard]["fields"][1][-1], "Arc linkage")
        e.set(j, {98: chosen, 114: slot, 135: chosen, 196: e.pc[guard]})
        e.set(guard, {21: chosen, 38: slot, 71: chosen})


def predict(im, rows, shared):
    e = Evidence(im, rows)
    owners = owner_peers(e)
    got = shared_bindings(e, shared, owners)
    display(e)
    properties(e, got)
    slots = collectors(e, owners, got)
    hub_cleanup(e, owners, *slots)
    maps(e, owners, *slots)
    e.record["disjoint_functions"] = e.reads
    return e


def place(row, fields):
    out = bytearray(row["raw"])
    require(set(fields) == {f[0] for f in row["fields"]}, "missing or additional field")
    for p, k, add, sym in row["fields"]:
        require(k in (2, 4, 9) and out[p:p+4] == bytes(4), "nonzero placement")
        struct.pack_into("<i", out, p, fields[p]+add-row["pc"]-p)
    return bytes(out)


def expect_refusal(action):
    try:
        action()
    except ValueError:
        return
    raise AssertionError("negative input accepted")


def negative_controls(e, rows, result):
    # The first attempt reused the application's formatter and the one-shard
    # comparator. Reproduce all three failures directly from outside references.
    attempted = json.loads((HERE / "initial.json").read_text())
    prior = {43: (226, e.record["owner_display"]["app_control"]),
             44: (313, e.field(e.edge(e.record["source_matches"]["owners"], 0x88), 313)),
             45: (88, e.record["owner_display"]["app_control"])}
    require(len(attempted) == 3 and set(prior) == {o["j"] for o in attempted}, "attempts")
    controls = []
    def control(j, p, wrong, label):
        bad = place(rows[j], e.bind[j] | {p: wrong})
        diffs = [i for i, (x, y) in enumerate(zip(bad, result[j])) if x != y]
        require(diffs and all(p <= i < p+4 for i in diffs), "ineffective control")
        controls.append(dict(role=label, pc=e.pc[j], offset=p, alternative=wrong,
                             differences=diffs, sha256=digest(bad)))
        return bad
    for old in attempted:
        j = old["j"]
        p, dest = prior[j]
        bad = control(j, p, dest, "initial parent reuse")
        require(bad.hex() == old["attempt"] and old["failed"] == [p] and
                e.pc[j] == old["pc"] and e.bind[j] | {p: dest} ==
                {int(k): v for k, v in old["fields"].items()}, "first attempt")
    for j, p, k, q, why in (
            (5, 114, 7, 114, "database slot for directory"),
            (11, 98, 7, 98, "other shard navigator"),
            (6, 214, 23, None, "nonlocal singleton"),
            (41, 38, 33, 38, "same bytes, different Arc"),
            (42, 27, 31, 27, "other option"),
            (21, 9, 18, 9, "different String vtable"),
            (20, 14, 22, 14, "another Error literal"),
            (39, 60, 40, 26, "other CString overload"),
            (36, 588, 14, 1008, "destructive Location"),
            (38, 314, 9, 425, "other temporary Arc"),
            (13, 215, 17, 404, "other property drop"),
            (8, 219, 43, 382, "owner vector")):
        control(j, p, e.pc[k] if q is None else e.bind[k][q], why)
    for a in e.pc:
        expect_refusal(lambda: e.code(a))
    expect_refusal(lambda: nearest([1, 3], 2))
    expect_refusal(lambda: place(rows[1], {}))
    expect_refusal(lambda: check_fields(rows[1]["raw"], rows[1]["fields"]*2))
    expect_refusal(lambda: check_fields(rows[1]["raw"], [[113, 2, -4, "wrong type"]]))
    expect_refusal(lambda: check_fields(rows[1]["raw"], [[113, 4, 0, "wrong addend"]]))
    return controls


def historic(ref, cache):
    if ref["path"] not in cache:
        cache[ref["path"]] = json.loads((ROOT / ref["path"]).read_text())
    doc = cache[ref["path"]]
    require(ref["pointer"][-1] == "relocations", "historical field pointer")
    for key in ref["pointer"][:-1]:
        doc = doc[key]
    return doc


def previous(hist, meta, row, target, cache):
    old = historic(hist["relocations"], cache)
    origin = historic(hist["compiler_record"], cache)
    symbols = {v["offset"]: v.get("symbol") for v in origin.get("bindings", [])}
    fields = [[v["offset"], v.get("kind", v.get("type")), v["addend"],
               v.get("symbol", symbols.get(v["offset"]))] for v in origin["relocations"]]
    require(fields == meta["fields"] and origin["symbol"] == meta["symbol"] and
            origin["source_offset"] == meta["offset"], "source provenance")
    require(hist["pc"] == old["start"] == row["pc"], "historical identity")
    src = hist["source"]
    raw = (ROOT / src["path"]).read_bytes()
    if src["encoding"] == "hex":
        raw = bytes.fromhex(raw.decode())
    body = raw[src["offset"]:src["offset"]+len(target)]
    require(digest(body) == src["body_sha256"], "prior source")
    remaining = {f["offset"] for f in old["relocations"]}
    keep = [v for v in row["fields"] if v[0] in remaining]
    require(len(keep) == len(remaining) == len(old["relocations"]), "former mask")
    check = compare(body, target, mask(keep))
    require(check["relocation_qualified"], "reproduce prior comparison")
    return dict(id=hist["id"], registry=hist["registry"], sha256=digest(body),
                remaining=sorted(remaining), comparison=check)


def compare_after_freeze(im, rows, e, result):
    # Read prior reports and target text only after both independent
    # redactions have produced identical complete predictions.
    historical = json.loads((HERE / "historical.json").read_text())
    metadata = json.loads((HERE / "compiler.json").read_text())["sections"]
    cache = {}
    records = []
    totals = Counter()
    placed = bytearray()
    require(len(historical) == len(rows), "historical row count")
    for j, row in enumerate(rows):
        pc = row["pc"]
        n = len(row["raw"])
        require(im.fdes[pc]["end"] == pc+n, "FDE endpoint")
        target = bytes(im.body(pc, n))
        raw, fields = row["raw"], row["fields"]
        unlinked = compare(raw, target, mask(fields))
        final = compare(result[j], target, [])
        prior = previous(historical[j], metadata[j], row, target, cache)
        require(unlinked["relocation_qualified"] and final["raw_equal"], f"comparison {pc:#x}")
        if not j:
            require(prior["comparison"]["raw_equal"] and not prior["remaining"], "control")
            continue
        require(prior["remaining"] and prior["comparison"]["raw_equal"] == (j == 42),
                "only the previously masked option already agrees raw")
        bad = bytes([raw[0] ^ 1])+raw[1:]
        require(not compare(bad, target, mask(fields))["relocation_qualified"], "opcode")
        failures = []
        for p, _, _, _ in fields:
            changed = place(row, e.bind[j] | {p: e.bind[j][p]+1})
            require(changed != target and changed[:p] == target[:p] and
                    changed[p+4:] == target[p+4:], "shifted field")
            failures.append(p)
        records.append(dict(index=j, start=pc, end=pc+n, source_offset=len(placed),
                            raw_hex=raw.hex(), placed_sha256=digest(result[j]),
                            target_hex=target.hex(), target_sha256=digest(target), prior=prior,
                            unplaced=unlinked, final=final, plus_one_rejected=failures,
                            fields=[dict(offset=p, kind=k, addend=a, symbol=s,
                                         destination=e.bind[j][p]) for p, k, a, s in fields]))
        placed.extend(result[j])
        totals.update(dict(windows=1, newly_raw_equal=int(not prior["comparison"]["raw_equal"]),
                           bytes=n, raw_unlinked=unlinked["raw_equal_bytes"],
                           raw_prior=prior["comparison"]["raw_equal_bytes"],
                           raw_placed=final["raw_equal_bytes"], fields=len(fields),
                           remaining_before=len(prior["remaining"]), shifted_controls=len(failures),
                           changed_opcode_controls=1))
    require(totals["windows"] == 45 and totals["remaining_before"] == 129 and
            totals["bytes"] == totals["raw_placed"] == 12830, "scope summary")
    return bytes(placed), records, dict(totals)


def serialize(doc):
    return (json.dumps(doc, indent=2)+"\n").encode()


def run(fresh=None):
    rows, shared = compiler(fresh)
    im = unwind.load_target()
    require(digest(im.data) == SHA, "node #115")
    frozen = None
    for fill in (0x55, 0xaa):
        e = predict(redact(im, rows, fill), rows, shared)
        result = [place(row, b) for row, b in zip(rows, e.bind)]
        current = serialize([e.record, e.bind, [b.hex() for b in result]])
        require(frozen is None or frozen == current, "redaction dependence")
        frozen = current
    controls = negative_controls(e, rows, result)
    placed, records, totals = compare_after_freeze(im, rows, e, result)
    comparison = dict(target_sha256=SHA, withheld=[hex(p) for p in e.pc], fills=[85, 170],
                      prediction_sha256=digest(frozen), control_pc=e.pc[0], totals=totals,
                      counterexamples=controls, records=records)
    return {"placed.bin": placed, "comparison.json": serialize(comparison),
            "witnesses.json": serialize(e.record)}, totals


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--write", action="store_true", help="materialize the comparison packet")
    parser.add_argument("--owner", help="check newly captured private collector build")
    args = parser.parse_args()
    output, totals = run(args.owner)
    for file, data in output.items():
        if args.write:
            (HERE / file).write_bytes(data)
        require((HERE / file).read_bytes() == data, f"replay mismatch {file}")
        print(digest(data), file)
    print("node115", SHA)
    print(json.dumps(totals, sort_keys=True))


if __name__ == "__main__":
    main()
