"""Static whole-body #115 JSON visitor and promoted length argument comparison."""
import json
from pathlib import Path
import re
import struct
import sys

import capstone
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP

sys.path.insert(0, "tools")
from byte_progress import compare, compare_data, digest, loads_evidence, require
import unwind_compare_115 as uw

HERE = Path(__file__).resolve().parent
PREVIOUS = Path("research/work-items/RE-009-node115-abci-json-restore")
HARNESS = Path("research/work-items/RE-015-node115-constants-crate-identity/harness")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START = (0x1F3D760, 0x404C260)
SIZE = (2115, 2242)
WRAPPER = (0x1D74270, 0x3EF18B0)
SLICE = (0x6420348, 0x647B670)
LITERAL = (0x5D2AE8, 0x7C26C4)
TEXT = b"struct AbciStateDe with 1 element"
LENGTH = (0x6420058, 0x647B348)
STATE = (0x6426370, 0x64806C0)
PLT = 0x63F0A50
GOT = {0x64E08F8: 0x5C56B60, 0x64DF480: 0x6355830, 0x64DF4A0: 0x635DE30,
       0x64DF490: 0x141E251, 0x64DF520: 0x1681DA0, 0x64DF848: 0x1681E40, 0x64DF4C0: 0x1680CAB}
RODATA = {0x458FC8: b"exchange", 0x4325C4: b"\x0fmissing field \x60\xc0\x01\x60\0",
          0x43351A: b"\x11duplicate field \x60\xc0\x01\x60\0"}
LOCATIONS = (((0x64229E8, 0x647DD08), "read.rs", 570, 9),
             ((0x6424458, 0x647F5E8), "de.rs", 1849, 17),
             ((0x6424440, 0x647F5D0), "de.rs", 1838, 17))
# Required tokens of the compiler relocation at each observed target.
ROLES = [
    (0x1D75420, 0x3EF1A90, "10peek_error"), (0x1DB9350, 0x3F479F0, "12has_next_key"),
    (0x1D75560, 0x3EF1B00, "10IgnoredAny"), (0x1F2BD40, 0x40908E0, "18deserialize_struct 8Exchange"),
    (0x1DBE700, 0x3F4CB30, "16has_next_element"), (0x1D77CF0, 0x3EF3560, "7end_seq"),
    (0x1D990C0, 0x3F22170, "13drop_in_place 8Exchange"), (0x1D77B70, 0x3EF34A0, "7end_map"),
    (0x1DAEB80, 0x3F38B20, None), (0x2CF8390, 0x4671240, "12fix_position"),
    (0x2CF1300, 0x45A8F80, "14invalid_length"), (0x24A7C50, 0x46DD7F0, "7Display3fmt"),
    (0x2E31FB0, 0x46F32C0, "6custom 9Arguments"), (0x1D76FD0, 0x3EF2AB0, "17peek_invalid_type"),
    (0x1D936C0, 0x3F1C010, "13drop_in_place 6Result 11AbciStateDe"),
    (0x1D9F780, 0x3F29440, "13drop_in_place 11AbciStateDe"),
    (0x2C881E0, 0x3CF1010, "13drop_in_place 8Exchange")]
COMMON = {0x64E08F8: "7StrRead 9parse_str", 0x64DF508: "memcpy", 0x64DF480: "_rjem_malloc",
          0x64DF4A0: "_rjem_sdallocx", 0x64DF490: "18handle_alloc_error",
          0x64DF520: "24panic_const_add_overflow", 0x64DF848: "24panic_const_sub_overflow",
          0x64DF4C0: "16panic_in_cleanup", PLT: "_Unwind_Resume"}


def packed(value):
    return json.loads(json.dumps(value, default=bytes.hex, sort_keys=True))


def relocs(o, sec, at, size):
    return [(k - at, kind, sym, add) for k, (kind, sym, add) in sorted(o.relocations(sec).items())
            if at <= k < at + size]


def mask(fields):
    return [dict(offset=k, width=4, kind=kind, addend=a) for k, kind, _, a in fields]


class Target(uw.Image):
    def __init__(self):
        raw = Path(uw.TARGET).read_bytes()
        require(digest(raw) == SHA, "Linux #115 identity")
        super().__init__(raw, uw.TARGET_NAMES)
        self.dyn = {}
        imports = {}
        names = [name for name, _, _ in self._symtab(".dynsym", ".dynstr")]
        for sec in (".rela.dyn", ".rela.plt"):
            s = self.secs[sec]
            for slot, info, add in struct.iter_unpack("<QQq", raw[s["offset"]:s["offset"] + s["size"]]):
                kind = info & 0xffffffff
                if sec == ".rela.dyn":
                    require(slot not in self.dyn, "duplicate RELA")
                    self.dyn[slot] = kind, add
                if kind in (6, 7):
                    imports[slot] = kind, names[info >> 32], add
        plt = self.read(".plt", PLT, 6)
        require(plt[:2] == b"\xff\x25" and PLT + 6 + struct.unpack("<i", plt[2:])[0] == 0x64EE178
                and imports[0x64EE178] == (7, "_Unwind_Resume", 0)
                and imports[0x64DF508] == (6, "memcpy", 0), "imports")
        for v, dest in GOT.items():
            require(self.dyn[v] == (8, dest), f"GOT {v:#x}")
        for i, v in enumerate(START):
            fde = self.fdes[v]
            require((fde["end"], fde["fde"], fde["lsda"]) ==
                    (v + SIZE[i], (0x10C6024, 0x12876F8)[i], (0x1DDB88, 0x3229D0)[i]), "FDE")
            caller = WRAPPER[i]
            require(self.fdes[caller]["end"] == caller + 368 and self.call(caller + 0x4a) == v,
                    "from_str wrapper")
            require(self.call((0x26A382E, 0x422E62E)[i]) == caller, "file reader")

    def read(self, section, v, n):
        s = self.secs[section]
        require(s["address"] <= v < v + n <= s["address"] + s["size"], f"{v:#x} outside {section}")
        pos = s["offset"] + v - s["address"]
        return self.data[pos:pos+n]

    def call(self, v):
        op = self.body(v, 5)
        require(op[0] == 0xe8, "direct call")
        return v + 5 + struct.unpack("<i", op[1:])[0]


def decode(v, code):
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    instructions, refs, branches = {}, {}, []
    for op in cs.disasm(code, v):
        pc = op.address - v
        instructions[pc] = op
        if op.mnemonic == "call" and op.operands[0].type == X86_OP_IMM:
            require(op.imm_size == 4, "call width")
            refs[pc + op.imm_offset] = op, op.operands[0].imm
        if op.group(capstone.CS_GRP_JUMP):
            require(op.operands[0].type == X86_OP_IMM, "jump")
            branches.append((pc, op.operands[0].imm - v))
        for operand in op.operands:
            if operand.type == X86_OP_MEM and operand.mem.base == X86_REG_RIP:
                require(op.disp_size == 4 and op.disp_offset + 4 == op.size, "RIP field")
                refs[pc + op.disp_offset] = op, op.address + op.size + operand.mem.disp
    require(sum(op.size for op in instructions.values()) == len(code)
            and all(dest in instructions for _, dest in branches), "incomplete decode or jump outside body")
    return instructions, refs, branches


class Probe:
    """Follow local section symbols and cross-codegen-unit references in rustc's ET_REL files."""
    def __init__(self, directory):
        self.defs = {}
        for path in sorted(directory.glob("readprobe.*.rcgu.o")):
            o = uw.Object(path.read_bytes())
            for j, (name, kind, sec, _, _) in enumerate(o.syms):
                if kind in (1, 2) and name and 0 < sec < len(o.sh):
                    self.defs.setdefault(o.text(name), []).append((o, j))
        self.name, = (s for s in self.defs if "18deserialize_struct" in s and "11AbciStateDe" in s)
        (self.obj, sym), = self.defs[self.name]
        _, kind, self.sec, self.at, n = self.obj.syms[sym]
        require(kind == 2 and n > 0, "visitor STT_FUNC")
        self.body = self.obj.body(self.sec, self.at, n)[0]
        self.fields = relocs(self.obj, self.sec, self.at, n)

    def resolve(self, o, sym):
        if not o.syms[sym][2]:
            (o, sym), = self.defs[o.symbol(sym)]
        _, kind, sec, at, n = o.syms[sym]
        if kind == 3:
            require(at == n == 0, "section origin")
            n = len(o.section(sec))
        return o, sec, at, n

    def data(self, o, sym, extra=0, length=None):
        o, sec, at, n = self.resolve(o, sym)
        length = n if length is None else length
        require(o.section_name(sec).startswith((".data.rel.ro", ".rodata"))
                and 0 <= extra < extra + length <= n, "object data range")
        begin = at + extra
        return o, o.section(sec)[begin:begin+length], relocs(o, sec, begin, length)

    def helper(self, t, sym, v):
        if v in (PLT, 0x64DF508, 0x64DF480, 0x64DF4A0):
            return None
        v = GOT.get(v, v)
        o, sec, at, n = self.resolve(self.obj, sym)
        require(o.section_name(sec).startswith(".text"), "helper type")
        code = o.body(sec, at, n)[0]
        m = t.fdes[v]["end"] - v
        result = dict(start=v, source_size=n, target_size=m, source_sha256=digest(code))
        if n == m:
            rows = mask(relocs(o, sec, at, n))
            cmp = compare(code, t.body(v, m), rows)
            result.update(relocations=rows, comparison=cmp)
        return result

    def argument(self, i, sym, dest):
        obj, value, fields = self.data(self.obj, sym)
        if dest in RODATA:
            require(value == RODATA[dest] and not fields, "format or key literal")
            return dict(literal=value.hex())
        (off, kind, child, add), = fields
        require(kind == 1 and value[off:off+8] == bytes(8), "R_X86_64_64")
        row = dict(offset=off, width=8, kind=kind, addend=add)
        if dest in (LENGTH[i], STATE[i]):
            require((off, add, len(value)) == (24, 0, 32), "vtable method")
            name = obj.symbol(child)
            require("8Expected3fmt" in name and ("11AbciStateDe" in name) == (dest == STATE[i]),
                    "expected vtable role")
            return dict(vtable=value.hex(), method=name, relocation=row)
        n = struct.unpack_from("<Q", value, 8)[0]
        _, raw, subfields = self.data(obj, child, add, n)
        require(off == 0 and not subfields, "str reference")
        if dest == SLICE[i]:
            _, entire, _ = self.data(obj, child)
            require(len(value) == 16 and add == 0 and raw == entire == TEXT, "promoted str extent")
            return dict(slice=value.hex(), literal=raw.hex(), relocation=row, symbol=obj.symbol(child))
        _, file, line, column = next(r for r in LOCATIONS if r[0][i] == dest)
        require(len(value) == 24 and raw.endswith(f"/serde_json-1.0.152/src/{file}".encode())
                and struct.unpack("<II", value[16:]) == (line, column), "source panic location")
        return dict(file=file, line=line, column=column, relocation=row)

    def source(self, t, i):
        v = START[i]
        _, refs, _ = decode(v, t.body(v, SIZE[i]))
        by_dest, links = {}, []
        for k, kind, sym, add in self.fields:
            dest = refs[k][1]
            name = self.obj.symbol(sym)
            if dest in by_dest:
                require(by_dest[dest]["symbol"] == name, "conflicting object symbol")
            else:
                record = dict(symbol=name)
                if kind == 2 and "7Display3fmt" not in name:
                    record["data"] = self.argument(i, sym, dest)
                else:
                    record["helper"] = self.helper(t, sym, dest)
                by_dest[dest] = record
            links.append(dest)
        return packed(dict(function=self.name, frame=self.obj.frame(self.sec, self.at),
                           relocations=mask(self.fields), symbols=by_dest, destinations=links))


def extract(t, directory):
    old = Probe(directory / "control")
    prior = (PREVIOUS / "bodies.bin").read_bytes()[368:]
    require(old.body == prior and len(prior) == 2112 and len(old.fields) == 75, "control body")
    sources, bodies, data = [], bytearray(), bytearray()
    for i, tag in enumerate(("short", "long")):
        p = Probe(directory / tag)
        require(len(p.body) == SIZE[i], "visitor extent")
        src = p.source(t, i)
        sources.append(src)
        bodies.extend(p.body)
        arg = src["symbols"][str(SLICE[i])]["data"]
        data.extend(bytes.fromhex(arg["slice"] + arg["literal"]))
    return sources, bytes(bodies), bytes(data)


def check_argument(t, i, dest, data):
    if dest in RODATA:
        require(bytes.fromhex(data["literal"]) == RODATA[dest] == t.read(".rodata", dest, len(RODATA[dest])),
                "key/template mismatch")
        return
    row = data["relocation"]
    require(row["kind"] == 1 and row["width"] == 8, "object absolute data reference")
    if dest in (LENGTH[i], STATE[i]):
        method = 0x5C4F180 if dest == LENGTH[i] else (0x22F5C60, 0x3C4D7B0)[i]
        layout = (16, 8) if dest == LENGTH[i] else (0, 1)
        raw = struct.pack("<QQQQ", 0, *layout, 0)
        require(t.read(".data.rel.ro", dest, 32) == raw == bytes.fromhex(data["vtable"])
                and (row["offset"], row["addend"]) == (24, 0) and t.dyn[dest+24] == (8, method)
                and "8Expected3fmt" in data["method"]
                and ("11AbciStateDe" in data["method"]) == (dest == STATE[i]), "vtable")
    elif dest == SLICE[i]:
        require((row["offset"], row["addend"]) == (0, 0)
                and bytes.fromhex(data["slice"]) == struct.pack("<QQ", 0, len(TEXT))
                and bytes.fromhex(data["literal"]) == TEXT, "length argument")
    else:
        _, file, line, column = next(r for r in LOCATIONS if r[0][i] == dest)
        zero, n, ln, col = struct.unpack("<QQII", t.read(".data.rel.ro", dest, 24))
        kind, addr = t.dyn[dest]
        require((row["offset"], zero, kind) == (0, 0, 8)
                and (data["file"], data["line"], data["column"]) == (file, line, column)
                and (ln, col) == (line, column)
                and t.read(".rodata", addr, n).endswith(f"/serde_json/src/{file}".encode()),
                "serde_json Location suffix and coordinates")


def semantic_checks(i, ins, refs, branches):
    require((len(ins), len(refs), len(branches)) == ((475, 75, 97), (501, 77, 105))[i],
            "instruction census")
    for at, imm in ((0xb1, ord("[")), (0xba, ord("{")), (0x16d, 8),
                    (0x175, int.from_bytes(b"exchange", "little")), (0x27b, 2), (0x37d, 2),
                    (0x2a6, 0x27a8), (0x3b5, 0x27a8)):
        require(ins[at].operands[-1].type == X86_OP_IMM and ins[at].operands[-1].imm == imm, "state ABI")
    for at in (0x27b, 0x37d):
        op = ins[at].operands[0]
        require(op.type == X86_OP_MEM and op.mem.disp == 0x27d0 and op.size == 4, "child error tag")
    require(refs[0x277][1] == refs[0x379][1] == (0x1F2BD40, 0x40908E0)[i]
            and refs[0x286][1] == 0x64DF508 and refs[(0x53e, 0x559)[i]][1] == SLICE[i]
            and refs[(0x54c, 0x567)[i]][1] == (0x2CF1300, 0x45A8F80)[i], "field or invalid_length")
    indirect = [(k, op.op_str) for k, op in ins.items()
                if op.mnemonic == "call" and op.operands[0].type not in (X86_OP_MEM, X86_OP_IMM)]
    require(indirect == [(0x2a3, "r15"), (0x2ca, "r15")], "two calls through loaded memcpy")
    if i == 0:
        require(dict(branches)[0x2b4] == 0x63e and dict(branches)[0x3c3] == 0x629
                and dict(branches)[0x64e] == 0x72a and ins[0x64e].size == 5, "allocation failure order")


def check_code(t, i, src, body):
    v = START[i]
    native = t.body(v, SIZE[i])
    ins, refs, branches = decode(v, native)
    semantic_checks(i, ins, refs, branches)
    rows = src["relocations"]
    cmp = compare(body, native, rows)
    require(cmp["relocation_qualified"] and [r["offset"] for r in rows] == sorted(refs), "visitor")
    require("11AbciStateDe" in src["function"] and "18deserialize_struct" in src["function"], "type")
    roles = {r[i]: r[2] or ("9ErrorCode", "3std2io5error5Error")[i] for r in ROLES}
    roles.update(COMMON)
    data = set(RODATA) | {SLICE[i], LENGTH[i], STATE[i]} | {a[i] for a, *_ in LOCATIONS}
    require(set(map(int, src["symbols"])) == set(src["destinations"]) == set(roles) | data, "roles")
    for key, result in src["symbols"].items():
        dest = int(key)
        if dest in data:
            check_argument(t, i, dest, result["data"])
        else:
            require(all(part in result["symbol"] for part in roles[dest].split()), "helper symbol")
            h = result["helper"]
            if h:
                a = GOT.get(dest, dest)
                require(h["start"] == a and h["target_size"] == t.fdes[a]["end"] - a, "helper extent")
    placed, fields = bytearray(body), set()
    for r, dest in zip(rows, src["destinations"], strict=True):
        k = r["offset"]
        op, addr = refs[k]
        kind = 2 if dest in data or "7Display3fmt" in roles[dest] else 9 if dest in GOT or dest == 0x64DF508 else 4
        require(addr == dest and (kind == 2 or op.mnemonic == "call" or k == 0x286)
                and (r["kind"], r["width"], r["addend"]) == (kind, 4, -4)
                and body[k:k+4] == bytes(4), f"operand at {v+k:#x}")
        fields.update(range(k, k + 4))
        struct.pack_into("<i", placed, k, dest + r["addend"] - v - k)
    require(placed == native, "placed fields")
    frame = t.frame(v)
    require(not uw.differences(src["frame"], packed(frame)) and src["frame"]["sites"] == packed(frame["sites"])
            and src["frame"]["filters"] == packed(frame["filters"])
            and frame["personality"] == "rust_eh_personality", "CIE, FDE, personality or LSDA")
    peers = [a for a, f in t.fdes.items() if f["end"] - a == len(body)]
    matches = [a for a in peers if compare(body, t.body(a, len(body)), rows)["relocation_qualified"]]
    require(matches == [v], "expected one same-length FDE match")
    for k in range(len(body)):
        if k not in fields:
            bad = bytearray(native)
            bad[k] ^= 1
            require(not compare(body, bad, rows)["relocation_qualified"], "fixed-byte corruption")
    for k, (_, dest) in refs.items():
        bad = bytearray(native)
        bad[k] ^= 1
        require(compare(body, bad, rows)["relocation_qualified"] and bad != placed
                and v+k+4+struct.unpack_from("<i", bad, k)[0] != dest, "redirect")
    helpers = [a["helper"] for a in src["symbols"].values() if a.get("helper")]
    hit = sum(h.get("comparison", {}).get("relocation_qualified", False) for h in helpers)
    print(hex(v), len(body), "raw", cmp["raw_equal_bytes"], "outside RELA", cmp["non_relocation_bytes"],
          "fields", len(refs), "placed", len(placed), "unique among", len(peers), "FDEs")
    print("instructions", len(ins), "branches", len(branches), "LSDA sites", len(frame["sites"]),
          "helper matches", hit, "of", len(helpers))
    return packed(dict(start=v, end=v+len(body), source_offset=sum(SIZE[:i]), source_body_sha256=digest(body),
                       target_body_sha256=digest(native), relocations=rows, comparison=cmp, target_unwind=frame,
                       same_length_fdes=peers, matches=matches, instructions=len(ins), local_branches=len(branches),
                       rejected_fixed=len(body)-len(fields), rejected_redirects=len(refs), compiler=src))


def check_data(t, sources, raw):
    records, pos = [], 0
    for i, src in enumerate(sources):
        arg = src["symbols"][str(SLICE[i])]["data"]
        for dest, section, field, n in [(SLICE[i], ".data.rel.ro", "slice", 16),
                                        (LITERAL[i], ".rodata", "literal", 33)]:
            value = bytes.fromhex(arg[field])
            require(len(value) == n and raw[pos:pos+n] == value, "object data")
            native = t.read(section, dest, n)
            rows = [dict(offset=0, width=8, kind=8, addend=LITERAL[i])] if field == "slice" else []
            cmp = compare_data(value, native, rows, t.dyn, dest)
            require(cmp["raw_equal"], "data bytes")
            # The full comparison above rejects additional slots. Use
            # precisely those slots again for the byte mutation controls.
            dyn = {dest + row["offset"]: t.dyn[dest + row["offset"]] for row in rows}
            for k in range(n):
                bad = bytearray(native)
                bad[k] ^= 1
                try:
                    changed = compare_data(value, bad, rows, dyn, dest)
                except ValueError:
                    require(field == "slice" and k < 8, "unexpected corrupted data error")
                else:
                    require(not changed["relocation_qualified"], "altered data accepted")
            if rows:
                try:
                    compare_data(value, native, [dict(rows[0], addend=LITERAL[1-i])], t.dyn, dest)
                except ValueError:
                    pass
                else:
                    raise ValueError("cross-copy str redirection accepted")
            records.append(dict(address=dest, section=section, size=n, visitor=START[i],
                                source_offset=pos, source_body_sha256=digest(value),
                                target_body_sha256=digest(native), comparison=cmp, relocations=rows))
            pos += n
    require(pos == len(raw) == 98, "total data")
    print("4 data objects, 98 raw bytes equal, 82 outside 2 RELATIVE fields, both redirects rejected")
    return records


def registry(census):
    import runpy
    previous = loads_evidence((PREVIOUS / "census.json").read_bytes())
    old = runpy.run_path(str(PREVIOUS / "census.py"))["build_delta"](previous["records"], "", "")
    prior = old["windows"][1]
    require(prior["start"] == START[0] and prior["comparison_mode"] == "extent-mismatch"
            and prior["source"]["body_sha256"] == census["control"]["sha256"], "previous row")
    prefix = f"research/work-items/{HERE.name}"
    evidence = f"{prefix}/census.json"

    def window(r, field, i, label, basis):
        name = "bodies" if field == "records" else "data"
        source = dict(path=f"{prefix}/{name}.bin", encoding="binary", offset=r["source_offset"],
                      length=r.get("size", SIZE[0]), body_sha256=r["source_body_sha256"])
        rel = dict(path=evidence, pointer=[field, i, "relocations"]) if r["relocations"] else None
        return dict(component="abci", target="node115", label=label, source=source, evidence=evidence,
                    target_body_sha256=r["target_body_sha256"], boundary_basis=basis, relocations=rel,
                    source_kind="Rust 1.95.0 serde_json 1.0.152 derived state visitor with boxed layout witness")

    r = census["records"][0]
    w = window(r, "records", 0, prior["label"], "Whole #115 .text FDE and rustc STT_FUNC, caller, CFI and LSDA")
    w.update(id=prior["id"], prior_candidate=prior, start=r["start"], end=r["end"])
    data = []
    for i, r in enumerate(census["data_records"]):
        v = r["address"]
        if v in SLICE:
            # The two promoted &str objects are already in fp-abci-expected-strs.
            continue
        require(v in LITERAL and r["size"] == 33 and not r["relocations"], "literal registration")
        row = window(r, "data_records", i, f"AbciStateDe JSON length expectation literal ({v:#x})",
                     "Complete referenced UTF-8 bytes and compiler section")
        data.append(dict(row, address=v, section=r["section"], size=r["size"],
                         id=f"node115-abci-json-expectation-{v:x}"))
    require(tuple(r["address"] for r in data) == LITERAL, "register only the two literal objects")
    return {Path("research/byte-windows/abci-state-json-visitors.json"): dict(schema_version=1, windows=[w]),
            Path("research/data-windows/abci-state-json-visitors.json"):
                dict(schema_version=1, windows=[], data_windows=data)}


def stable_symbols(census):
    # Retain the raw names in the capture. On rebuild, permit path-dependent
    # anonymous symbol and CGU hash changes, preserving equality classes.
    seen = {}

    def token(match):
        return seen.setdefault(match[0], f"<class{len(seen)}>")

    return re.sub(r"(?<=anon\.)[0-9a-f]{32}|(?<=\.llvm\.)[0-9]+|Cs[A-Za-z0-9]+_",
                  token, json.dumps(census, sort_keys=True))


def check(t, sources, bodies, data, write=False):
    old = (PREVIOUS / "bodies.bin").read_bytes()[368:]
    require(len(old) == 2112 and digest(old) == "671ac9661b896066a33789e86f5d9d4998291f9bb7120a06c8615ca96f8796eb",
            "previous 2112-byte visitor")
    require(len(bodies) == sum(SIZE) and len(sources) == 2
            and digest(bodies[SIZE[0]:]) == "cce9747a84f4e81c8c0cf91c19bd21082d7c6d16a59055da917192017b580237",
            "two full STT_FUNCs including prior 2242-byte visitor")
    records = [check_code(t, i, src, bodies[sum(SIZE[:i]):sum(SIZE[:i+1])]) for i, src in enumerate(sources)]
    inputs = {p.name: digest(p.read_bytes()) for p in
              [HERE / "reader.rs", HERE / "exchange.rs", HERE / "rebuild.py",
               HARNESS / "Cargo.toml", HARNESS / "Cargo.lock"]}
    census = dict(target_sha256=SHA, inputs=inputs, records=records, data_records=check_data(t, sources, data),
                  control=dict(size=len(old), sha256=digest(old), source=str(PREVIOUS / "bodies.bin"),
                               offset=368, comparison_mode="extent-mismatch"))
    files = {HERE / "bodies.bin": bodies, HERE / "data.bin": data}
    for path, shard in registry(census).items():
        files[path] = (json.dumps(shard, separators=(",", ":"), sort_keys=True) + "\n").encode()
    path = HERE / "census.json"
    if write:
        path.write_text(json.dumps(census, indent=2, sort_keys=True) + "\n")
    else:
        require(stable_symbols(census) == stable_symbols(loads_evidence(path.read_bytes())), "census")
    for f, value in files.items():
        if write:
            f.write_bytes(value)
        require(f.read_bytes() == value, f.name)
    print("target", SHA)
    print("control", len(old), digest(old))
    for name in ("bodies.bin", "data.bin", "census.json"):
        print(name, digest((HERE / name).read_bytes()))


if __name__ == "__main__":
    saved = loads_evidence((HERE / "census.json").read_bytes())
    check(Target(), [r["compiler"] for r in saved["records"]],
          (HERE / "bodies.bin").read_bytes(), (HERE / "data.bin").read_bytes())
