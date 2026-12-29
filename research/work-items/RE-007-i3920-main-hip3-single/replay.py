"""RE-007 #3920. Check the whole MainOrHip3 JSON reader and its first link edges."""
import argparse
from collections import Counter, defaultdict
import io
import json
from pathlib import Path
import re
import runpy
import struct
import subprocess

ITEMS = Path("research/work-items")
HERE = Path(__file__).resolve().parent
FLOW = runpy.run_path(str(ITEMS / "RE-010-dex-hip3-dispatch/replay.py"))
JOINT = runpy.run_path(str(ITEMS / "RE-010-dex-hip3-joint/verify.py"))
from tree import ELFFile, bp, digest, eh_frame_records, read, require, unwind

fields, flipped = FLOW["HIGH"]["fields"], FLOW["HIGH"]["flipped"]
relative, resolve = JOINT["relative"], JOINT["resolve"]
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END, PARENT = 0x1e14ba0, 0x1e16bf9, 0x2bc2ec0
N = END - START
JEM = {0x6355830: "_rjem_malloc", 0x635de30: "_rjem_sdallocx"}
PINS = {
    "RE-010-dex-hip3-dispatch/flow.json": "43d2b543c87fbf053ab86be25a013776c545575c516b81bb162ae9da1b86dd30",
    "RE-010-dex-hip3-bindings/bindings.json": "a3db5e79d93821b36eb467d35f6d9267841e2069e944a5bf75cd4e28822eafb9",
    "RE-002-node115-jemalloc-source-link/linked-comparison.json":
        "9ddce9dd765b12be5022ce8f018349e0a49fc6a9a907956143dac467c640fbf0",
}


def canonical(name):
    # Unmodified names are used for all ELF lookups. Remove path-sensitive
    # hashes and v0 identifiers only when serializing a repeatable report.
    return re.sub(r"anon\.[0-9a-f]{32}", "anon", JOINT["DROP"]["canonical"](name))


def base(code, pc, r):
    return resolve(code, pc, r["offset"]) - 4 - r["addend"]


def normalized(rows):
    return [dict(r, symbol=canonical(r["symbol"])) for r in rows]


class Target:
    def __init__(self):
        raw = Path("artifacts/node/115/hl-node").read_bytes()
        require(digest(raw) == SHA, "wrong Linux x86-64 node #115")
        self.elf = ELFFile(io.BytesIO(raw))
        self.frames = {r["start"]: r for r in eh_frame_records(raw)[1]}
        self.rel = relative(self.elf)
        self.imports = JOINT["imports"](self.elf)
        self.body = read(self.elf, START, N, ".text")
        inputs = []
        for name, pin in PINS.items():
            buf = (ITEMS / name).read_bytes()
            require(digest(buf) == pin, name)
            inputs.append(json.loads(buf))
        prior, self.bindings, native = inputs
        self.prior = prior["records"][str(START)]
        require(self.bindings["target_sha256"] == native["target_sha256"] == SHA, "prior pin")
        self.native = {r["start"]: r for r in native["records"] if r["start"] in JEM}
        require(self.frames[START] == self.prior["frame"] and self.frames[START]["end"] == END and
                digest(self.body) == self.prior["target_sha256"], "reader FDE")
        self.edges = {}
        # The older negative aligns different compiler offsets to #115. Use
        # only the #115 offsets and bindings. Never slide the current fields.
        for p, (old, i, a, d, role) in zip(self.prior["field_pairs"], self.bindings["edges"][str(START)],
                                           strict=True):
            require((old, i, a) == (p["offset"], p["target_offset"], p["target_base"]), "old pair")
            dest = self.rel[a] if p["kind"] == 9 and role != "import" else a
            require(i not in self.edges and dest == d, "old destination")
            self.edges[i] = (p["kind"], p["addend"], a, d, role)
        require(len(self.edges) == 175, "all sites")


def check_import(elf, imports, addr, r):
    if r["symbol"] in ("memcpy", "bcmp"):
        require(r["kind"] == 9 and imports[addr, 6] == r["symbol"], "GLOB_DAT")
    else:
        plt = read(elf, addr, 6, ".plt")
        require(r["kind"] == 4 and plt[:2] == b"\xff\x25" and
                imports[resolve(plt, addr, 2), 7] == r["symbol"] == "_Unwind_Resume", "resume PLT")


def switch(elf, start, addr, cases):
    require(len(cases) == 29, "switch length")
    data = read(elf, addr, len(cases)*4, ".rodata")
    expected = struct.pack("<29i", *(start+x-addr for x in cases))
    require(data == expected and data[4:8]+data[:4]+data[8:] != expected, "switch placement")


def check_flow(source, target, mask, cases, sites):
    """Traverse the decoded CFG with exactly the same labels on both sides."""
    rows = {r["offset"]: r for r in mask}
    pairs, refs, flips, jumps = FLOW["align"](source, target, rows, [(x, x) for x in cases], sites, sites)
    require(len(pairs) == 1350 and len(refs) == 175 and not flips and
            len(jumps[0]) == 98 and jumps[0] == jumps[1] and
            all(i == j for group in (pairs, refs) for i, j in group.items()), "reader CFG")
    insns = FLOW["decode"](source)
    direct = {pc for pc, op in insns.items() if op.mnemonic == "call" and op.op_str.startswith("0x")}
    indirect = {pc for pc, op in insns.items() if op.mnemonic == "call" and "rip" in op.op_str}
    registers = {pc: op.op_str for pc, op in insns.items() if op.mnemonic == "call" and pc not in direct | indirect}
    require(len(insns) == 1449 and len(direct) == 86 and len(indirect) == 32 and
            all(rows[pc+1]["kind"] == 4 for pc in direct) and
            all(rows[pc+2]["kind"] == 9 for pc in indirect), "direct and GOT calls")
    # Both memcpy calls use the SysV callee-preserved r12 loaded before
    # the first copy. The sole intervening call is the schema allocation.
    require(registers == {0x806: "r12", 0x82d: "r12"} and
            source[0x7e6:0x7e9].hex() == "4c8b25" and rows[0x7e9]["symbol"] == "memcpy" and
            rows[0x810]["target_destination"] == 0x6355830 and
            all("r12" not in op.op_str for i, op in insns.items() if 0x7e6 < i < 0x82d and i != 0x806) and
            {i for i in direct | indirect if 0x806 < i < 0x82d} == {0x80e}, "schema memcpy calls")
    require(source[0x12c:0x12f].hex() == "488d1d" and rows[0x12f]["target_base"] == 0x5cfb44 and
            source[0x1c9:0x1e0].hex() == "4883c1fe4883f91c0f87b401000048630c8b4801d9ffe1",
            "length minus two, 29 signed offsets")


def check_captured(node, report, b):
    """Replay the saved object, every field, the FDE, data and corruption controls."""
    rec, = report["records"]
    t, fr = node.body, node.frames[START]
    require(report["node_sha256"] == SHA and report["pins"] == PINS and
            rec["start"] == START and rec["end"] == END and rec["frame"] == fr, "reader")
    require(len(b) == N and digest(b) == rec["source_body_sha256"] and
            digest(t) == rec["target_body_sha256"], "text hashes")
    mask = rec["relocations"]
    cmp = bp.compare(b, t, mask)
    require(cmp == rec["comparison"] and cmp["relocation_qualified"] and
            (cmp["raw_equal_bytes"], cmp["non_relocation_bytes"]) == (7612, 7581), "object")
    require({r["offset"] for r in mask} == set(node.edges) and
            Counter(r["kind"] for r in mask) == {2: 56, 4: 86, 9: 33}, "field inventory")
    placed = bytearray(b)
    insns = FLOW["decode"](b)
    ends = {i+x.size-4 for i, x in insns.items() if x.size > 4}
    dests, counts = set(), Counter()
    for j, r in enumerate(mask):
        i = r["offset"]
        k, add, a, d, role = node.edges[i]
        require(i in ends and r["kind"] == k and r["width"] == 4 and r["addend"] == add and
                b[i:i+4] == bytes(4) and base(t, START, r) == a == r["target_base"] and
                d == r["target_destination"], "field")
        require(add == -4 or (add == 12 and a == 0x6422a30), "interior reference")
        struct.pack_into("<i", placed, i, a+add-START-i)
        require(not bp.compare(b, t, mask[:j]+mask[j+1:])["relocation_qualified"], "field omission")
        changed = flipped(t, i)
        require(bp.compare(b, changed, mask)["relocation_qualified"] and
                base(changed, START, r) != a, "changed field escaped the destination check")
        if role == "import":
            check_import(node.elf, node.imports, a, r)
        elif role == "switch":
            cases = rec["switch"]
            require(a == 0x5cfb44 and cases == [x[1] for x in node.prior["entries"]] and
                    set(cases) <= insns.keys(), "switch entries")
            switch(node.elf, START, a, cases)
        elif role == "data":
            saved = report["constants"][hex(a)]
            prior = node.bindings["data"][str(a)]
            require(saved == {key: val for key, val in prior.items() if key != "method"}, "data binding")
            if "literal" in saved:
                buf = bytes.fromhex(saved["literal"])
                require(read(node.elf, a, len(buf), ".rodata") == buf, "literal")
            else:
                buf, ptr, value = bytes.fromhex(saved["raw"]), saved["pointer"], saved["destination"]
                require(read(node.elf, a, len(buf), ".data.rel.ro") == buf and
                        node.rel[a+ptr] == value, "descriptor")
                if "payload" in saved:
                    payload = bytes.fromhex(saved["payload"])
                    require(read(node.elf, value, len(payload), ".rodata") == payload, "descriptor data")
                else:
                    dests.add(value)
        else:
            role = "code"
            dests.add(d)
        counts[role] += 1
    require(placed == t and rec["placed_sha256"] == digest(placed), "whole placement")
    require(counts == {"code": 117, "switch": 1, "data": 46, "import": 11} and
            len(dests) == len(report["helpers"]) == 40 and len(report["constants"]) == 18, "coverage")
    for va in dests | {PARENT}:
        h = report["helpers"][hex(va)] if va != PARENT else report["incoming"]
        n = node.frames[va]["end"] - va
        require(h["frame"] == node.frames[va] and h["size"] == n and
                h["target_sha256"] == digest(read(node.elf, va, n, ".text")), "callee frame")
    f, g, lsda = map(bytes.fromhex, rec["unwind"])
    require(len(f) == len(g) == 84 and f[12:17] == g[12:17] and f[21:] == g[21:] and
            g == read(node.elf, fr["fde"], 84, ".eh_frame") and len(lsda) == 456 and
            lsda == read(node.elf, fr["lsda"], 456, ".gcc_except_table"), "unwind")
    sites = FLOW["sites"](lsda)
    check_flow(b, t, mask, rec["switch"], sites)
    pads = {p for _, _, p, _ in sites if p}
    require(len(sites) == 74 and len(pads) == 36 and pads <= insns.keys(), "cleanup pads")
    for i in pads | {0, N-5, 0x19df, 0x1a4a}:
        require(not bp.compare(b, flipped(t, i), mask)["relocation_qualified"], "fixed mutation")
    incoming = read(node.elf, PARENT, 391, ".text")
    require(node.prior["incoming"] == [PARENT, 387] and incoming[386] == 232 and
            resolve(incoming, PARENT, 387) == START != resolve(flipped(incoming, 387), PARENT, 387),
            "incoming call")
    print("node #115", SHA)
    print(hex(PARENT), "+387 ->", hex(START), hex(END), "raw 7612/8281 fixed 7581/7581 placed 8281/8281")
    print("fields 175 PC32 56 PLT32 86 GOTPCREL 33; code 117 data 46 imports 11 switch 1")
    print("FDE", hex(fr["fde"]), "CIE", hex(fr["cie"]), "LSDA", hex(fr["lsda"]),
          "456 bytes", len(sites), "regions", len(pads), "landing pads")
    print("29 table entries, 18 constants, 40 first-level helpers (including 3 pointers)")
    print("negative controls: each omitted field, each changed destination, fixed bytes, pads, switch, incoming")


def function_name(name):
    return name.removeprefix(".text.unlikely.").removeprefix(".text.")


class Image:
    """Keep object identity through LLD, including duplicate local drop symbols."""

    def __init__(self, build):
        out = build / "release"
        self.elf = ELFFile(io.BytesIO((out / "alt_state_decode_bin").read_bytes()))
        self.rel = relative(self.elf)
        self.imports = JOINT["imports"](self.elf)
        self.symbols, self.defs, self.placements = defaultdict(list), defaultdict(list), {}
        for s in self.elf.get_section_by_name(".symtab").iter_symbols():
            if s.name and isinstance(s["st_shndx"], int):
                self.symbols[s.name].append(s)
        for line in (build / "link.map").read_text(encoding="utf-8").splitlines():
            if ":(.text." in line:
                pc, _, size, _, spec = line.split(None, 4)
                member, sec = spec[:-1].split(":(")
                key = "jemalloc.pic.o" if member.endswith("(jemalloc.pic.o)") else Path(member).name
                self.placements[key, sec] = (int(pc, 16), int(size, 16))
        paths = sorted((out / "deps").glob("alt_state_decode_bin-*.rcgu.o.rcgu.o"))
        jem, = out.glob("build/tikv-jemalloc-sys-*/out/build/src/jemalloc.pic.o")
        archive, = (out / "deps").glob("libtikv_jemalloc_sys-*.rlib")
        require(subprocess.check_output(["ar", "p", archive, jem.name]) == jem.read_bytes(), "native member")
        for path in [*paths, jem]:
            obj = ELFFile(io.BytesIO(path.read_bytes()))
            obj.unit = path.name
            for s in obj.get_section_by_name(".symtab").iter_symbols():
                if s.name and isinstance(s["st_shndx"], int):
                    self.defs[s.name].append((obj, obj.get_section(s["st_shndx"]), s))

    def get(self, addr, symbol):
        name = function_name(symbol)
        entry, = [x for x in self.symbols[name] if x["st_value"] == addr and x["st_info"]["type"] == "STT_FUNC"]
        size = entry["st_size"]
        (obj, sec, s), = [row for row in self.defs[name]
                          if self.placements.get((row[0].unit, row[1].name)) == (addr, size)]
        require(s["st_info"]["type"] == "STT_FUNC" and s["st_value"] == 0 and
                s["st_size"] == sec.data_size == size, ("object and link extent", name))
        return obj, sec, s

    def constant(self, obj, r, section):
        if section is not None:
            return obj, section, r["symbol_offset"]
        (obj, section, symbol), = self.defs[r["symbol"]]
        return obj, section, symbol["st_value"]


def native(node, image, addr, pc, name, src, mask, final, target):
    expected = node.native[addr]
    ref, = expected["builds"]
    require(JEM[addr] == ref["symbol"] == name and expected["unlinked_sha256"] == digest(src) and
            expected["sha256"] == digest(target), "native member pin")
    tls, = [s for s in image.elf.iter_segments() if s["p_type"] == "PT_TLS"]
    require(tls["p_memsz"] % tls["p_align"] == 0, "TLS block")
    for r, (i, k, symbol, a, add) in zip(mask, ref["fields"], strict=True):
        require((r["offset"], r["kind"], r["symbol"], r["addend"]) == (i, k, symbol, add), "native RELA")
        y, = image.symbols[symbol]
        if k == 22:
            require(symbol == "_rjem_je_tsd_tls" and y["st_info"]["type"] == "STT_TLS" and
                    struct.unpack_from("<i", final, i)[0] == y["st_value"]-tls["p_memsz"] and
                    struct.unpack_from("<i", target, i)[0] == a == -4264, "native TLS")
        else:
            if k == 42:
                r["relaxation"] = "gotpcrelx-mov-lea"
            require(k in (4, 42) and base(final, pc, r) == y["st_value"] and
                    base(target, addr, r) == a, "native destination")


def check_function(node, image, va, pc, name):
    obj, sec, sym = image.get(pc, name)
    fr = node.frames[va]
    n = fr["end"]-va
    b = sec.data()
    require(len(b) == n, ("FDE extent", hex(va)))
    t, f = read(node.elf, va, n, ".text"), read(image.elf, pc, n, ".text")
    pairs = list(fields(obj, sec))
    rows = [r for r, _ in pairs]
    if va in JEM:
        native(node, image, va, pc, sym.name, b, rows, f, t)
    else:
        for r in rows:
            if r["kind"] == 22:
                require("RandomState" in r["symbol"] and "KEYS" in r["symbol"] and
                        struct.unpack_from("<i", t, r["offset"])[0] == -1104, "RandomState TLS")
    cmp = bp.compare(b, t, rows)
    require(cmp["relocation_qualified"] and bp.compare(b, f, rows)["relocation_qualified"],
            ("body", hex(va), cmp["non_relocation_difference_offsets"][:8]))
    comparable = set(range(n))
    for r in rows:
        i = r["offset"]
        comparable.difference_update(range(i-{22: 3, 42: 2}.get(r["kind"], 0), i+4))
    require(not bp.compare(b, flipped(t, min(comparable)), rows)["relocation_qualified"], "helper mutation")
    u = unwind(node.elf, fr, sym.name, obj, sec)
    item = dict(frame=fr, size=n, symbol=canonical(sym.name), source_sha256=digest(b), target_sha256=digest(t),
                raw=cmp["raw_equal_bytes"], fixed=cmp["non_relocation_bytes"], fields=len(rows),
                # The object CIE back-pointer changes with section order. unwind()
                # has verified both CIEs, all CFI and LSDA bytes independently.
                target_fde_sha256=digest(bytes.fromhex(u[1])),
                lsda_sha256=digest(bytes.fromhex(u[2])) if u[2] else None)
    return item, obj, sec, pairs, f, cmp, u


def data_value(node, image, va, pc, obj, r, sec, helper):
    obj, s, off = image.constant(obj, r, sec)
    buf = s.data()
    if s.name.startswith(".rodata"):
        if s.name == ".rodata.cst16":
            b = buf[off:off+16]
        elif s.name == ".rodata.str1.1":
            b = buf[off:buf.index(0, off)+1]
        else:
            b = buf[off:]
        require(b and b == read(image.elf, pc, len(b), ".rodata") ==
                read(node.elf, va, len(b), ".rodata"), ("literal", hex(va)))
        return dict(literal=b.hex())
    require(off == 0 and buf == read(image.elf, pc, len(buf), ".data.rel.ro") ==
            read(node.elf, va, len(buf), ".data.rel.ro"), ("descriptor", hex(va)))
    (ref, part), = fields(obj, s)
    i = ref["offset"]
    dest, linked = node.rel[va+i], image.rel[pc+i]
    require(ref["kind"] == 1 and buf[i:i+8] == bytes(8), "absolute pointer")
    result = dict(raw=buf.hex(), pointer=i, destination=dest)
    if dest in node.frames:
        require((len(buf), i) in ((32, 24), (8, 0)) and ref["addend"] == 0, "method")
        helper(dest, linked, ref["symbol"])
    else:
        require(i == 0 and len(buf) in (16, 24, 32), "payload")
        _, part, offset = image.constant(obj, ref, part)
        start = offset + ref["addend"]
        n = 16 if len(buf) == 32 else struct.unpack_from("<Q", buf, 8)[0]
        b = part.data()[start:start+n]
        require(n and len(b) == n and b == read(node.elf, dest, n, ".rodata") ==
                read(image.elf, linked, n, ".rodata"), "pointed data")
        result.update(payload=b.hex())
    return result


def follow_shared_edges(node, image, bound, bodies, constants, helpers):
    """For every helper, verify all calls and data pointers back into this set."""
    totals = Counter()
    for va, (pairs, final) in bodies.items():
        t = read(node.elf, va, len(final), ".text")
        pc = bound[va][0]
        tags = []
        for r, _ in pairs:
            i, k = r["offset"], r["kind"]
            if va in JEM:
                # native() checks the full member, including TLS.
                continue
            a, addr = base(t, va, r), base(final, pc, r)
            if k == 22:
                tag = "RandomState TLS"
            elif a == 0x63f0a50 or (a, 6) in node.imports:
                check_import(node.elf, node.imports, a, r)
                check_import(image.elf, image.imports, addr, r)
                tag = "import"
            else:
                if k == 9:
                    a, addr = node.rel[a], image.rel[addr]
                if a in bound:
                    require(bound[a][0] == addr, ("shared call", hex(va), i))
                    tag = "shared code"
                elif hex(a) in constants:
                    value = constants[hex(a)]
                    region = ".rodata" if "literal" in value else ".data.rel.ro"
                    buf = bytes.fromhex(value.get("literal") or value["raw"])
                    require(read(image.elf, addr, len(buf), region) == buf, "shared data")
                    if "pointer" in value:
                        ptr = image.rel[addr+value["pointer"]]
                        if "payload" in value:
                            contents = bytes.fromhex(value["payload"])
                            require(read(image.elf, ptr, len(contents), ".rodata") == contents, "shared payload")
                        else:
                            require(ptr == bound[value["destination"]][0], "shared method")
                    tag = "shared data"
                else:
                    tag = "outer code" if a in node.frames else "outer data"
            tags.append(tag)
        counts = Counter(tags) if tags else Counter()
        if va in JEM:
            counts["native"] = len(pairs)
        helpers[hex(va)]["references"] = dict(counts)
        totals.update(counts)
    require(totals == {"native": 8, "RandomState TLS": 2, "shared code": 296, "shared data": 58,
                       "import": 38, "outer code": 121, "outer data": 108}, "helper field accounting")
    print("helper fields", dict(sorted(totals.items())))


def reader(image):
    (name, sym), = [(k, y) for k, symbols in image.symbols.items() for y in symbols
                    if "MainOrHip3" in k and "StrRead" in k and "struct_variant" in k and y["st_size"] == N]
    return name, sym["st_value"]


def source_pins(build):
    files = ("harness/Cargo.lock", "harness/l/src/dex.rs", "harness/b/Cargo.toml", "serde_core/src/de/impls.rs",
             "serde_json/src/read.rs", "memchr/src/arch/generic/memchr.rs", "compile.sh")
    inputs = {key: digest((build / key).read_bytes()) for key in files}
    for key in ("harness/Cargo.toml", "harness/l/Cargo.toml"):
        data = (build / key).read_bytes().replace(str(Path.cwd()).encode()+b"/src/", b"../../../../src/")
        inputs[key] = digest(data)
    return inputs


def control(node, build):
    image = Image(build)
    name, pc = reader(image)
    obj, s, _ = image.get(pc, name)
    b = s.data()
    rows = [r for r, _ in fields(obj, s)]
    cmp = bp.compare(b, node.body, rows)
    require(len(rows) == 175 and digest(b) == node.prior["source_sha256"] and cmp == node.prior["comparison"] and
            len(cmp["non_relocation_difference_offsets"]) == 576, "weight control")
    lsda = obj.get_section_by_name(".gcc_except_table."+name).data()
    require(lsda != read(node.elf, node.frames[START]["lsda"], len(lsda), ".gcc_except_table"), "negative LSDA")
    print("weight 2000", digest(b), "raw 7060/8281 fixed 7005/7581, 576 differences and changed LSDA")
    return dict(weight=2000, source_sha256=digest(b), lsda_sha256=digest(lsda),
                differences=cmp["non_relocation_difference_offsets"])


def collect(node, build, negative):
    inputs = source_pins(build)
    require(inputs == source_pins(negative), "source changed across weight control")
    bad = control(node, negative)
    image = Image(build)
    name, pc = reader(image)
    item, obj, sec, pairs, final, cmp, u = check_function(node, image, START, pc, name)
    source = sec.data()
    rec = dict(start=START, end=END, source_offset=0, source_body_sha256=digest(source),
               target_body_sha256=digest(node.body), frame=item["frame"], comparison=cmp, unwind=u,
               symbol=canonical(name))
    print("weight 1250", rec["source_body_sha256"])
    parent, = [k for k, v in image.symbols.items() if "MainOrHip3" in k and "StrRead" in k and
               any(x["st_size"] == node.frames[PARENT]["end"]-PARENT for x in v)]
    y, = image.symbols[parent]
    incoming, _, _, edges, caller, _, _ = check_function(node, image, PARENT, y["st_value"], parent)
    call, = [r for r, _ in edges if r["offset"] == 387]
    require(call["kind"] == 4 and call["addend"] == -4 and function_name(call["symbol"]) == name and
            resolve(caller, y["st_value"], 387) == pc, "dispatch binding")
    print("compiled dispatcher", hex(PARENT), incoming["size"], "bytes, raw", incoming["raw"],
          "fixed", incoming["fixed"], "fields", incoming["fields"])
    constants, helpers, bound, bodies = {}, {}, {}, {}

    def helper(va, address, symbol):
        key = hex(va)
        identity = (address, function_name(symbol))
        require(bound.setdefault(va, identity) == identity, "repeated code edge")
        if key not in helpers:
            row, _, _, sites, text, _, _ = check_function(node, image, va, address, symbol)
            helpers[key] = row
            bodies[va] = sites, text
            print("helper", key, row["size"], "raw", row["raw"], "fixed", row["fixed"], "fields", row["fields"])

    placed = bytearray(source)
    for r, part in pairs:
        i = r["offset"]
        k, add, a, d, role = node.edges[i]
        addr = base(final, pc, r)
        require((r["kind"], r["addend"]) == (k, add), "field identity")
        r.update(target_base=a, target_destination=d)
        if role == "switch":
            require(k == 2 and part.data() == bytes(116), "unlinked switch")
            cases = []
            for q, ref in fields(obj, part):
                j = q["offset"]
                require(j == 4*len(cases) and q["kind"] == 2 and ref.name == sec.name, "case label")
                cases.append(q["addend"]-j)
            switch(image.elf, pc, addr, cases)
            rec["switch"] = cases
        elif role == "import":
            check_import(image.elf, image.imports, addr, r)
        elif role == "data":
            v = data_value(node, image, a, addr, obj, r, part, helper)
            require(constants.setdefault(hex(a), v) == v, "repeated constant")
        else:
            helper(d, image.rel[addr] if k == 9 else addr, r["symbol"])
        struct.pack_into("<i", placed, i, a+add-START-i)
    rec["relocations"] = normalized(r for r, _ in pairs)
    require(len({pc for pc, _ in bound.values()}) == len(bound) == 40, "first-level placements")
    follow_shared_edges(node, image, bound, bodies, constants, helpers)
    # Distinct 351-byte Hip3Schema drops have identical object text. Redirect
    # the first call to its twin and verify the exact LLD placement rejects it.
    left, right = 0x1dab300, 0x2c962c0
    require(helpers[hex(left)]["source_sha256"] == helpers[hex(right)]["source_sha256"], "drop pair")
    r = next(r for r, _ in pairs if node.edges[r["offset"]][3] == left)
    changed = bytearray(final)
    struct.pack_into("<i", changed, r["offset"], bound[right][0]+r["addend"]-pc-r["offset"])
    require(bp.compare(source, changed, rec["relocations"])["relocation_qualified"] and
            base(changed, pc, r) == bound[right][0] != bound[left][0] == base(final, pc, r), "swapped drop")
    print("redirect to equal-length Hip3Schema drop survives masking, wrong LLD destination")
    rec["placed_sha256"] = digest(placed)
    print("helpers", len(helpers), "raw/size/fixed/fields",
          [sum(v[k] for v in helpers.values()) for k in ("raw", "size", "fixed", "fields")])
    return dict(node_sha256=SHA, pins=PINS, inputs=inputs, records=[rec], weight=1250, control=bad,
                incoming=incoming, helpers=helpers, constants=constants), source


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", type=Path, nargs=2, metavar=("CANDIDATE", "CONTROL"))
    parser.add_argument("--write", type=Path)
    opts = parser.parse_args()
    node = Target()
    if opts.build:
        report, b = collect(node, *opts.build)
    else:
        require(not opts.write, "writing requires both source builds")
        report, b = json.loads((HERE / "census.json").read_text(encoding="utf-8")), (HERE / "bodies.bin").read_bytes()
    check_captured(node, report, b)
    encoded = (json.dumps(report, sort_keys=True, indent=2)+"\n").encode()
    if opts.write:
        opts.write.mkdir(parents=True, exist_ok=True)
        (opts.write / "census.json").write_bytes(encoded)
        (opts.write / "bodies.bin").write_bytes(b)
    else:
        require(encoded == (HERE / "census.json").read_bytes() and b == (HERE / "bodies.bin").read_bytes(),
                "changed report or object text")
    print("census", digest(encoded), "object", digest(b))


if __name__ == "__main__":
    main()
