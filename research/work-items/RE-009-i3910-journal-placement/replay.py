#!/usr/bin/env python3
"""Predict ELF addresses without access to the seven caller instructions."""
import argparse
import array
import collections
from hashlib import sha256
import io
import json
from pathlib import Path
import struct
import sys

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

from extract import one, u32, PROBES

HERE = Path(__file__).resolve().parent
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
# Source offsets index prior raw, unlinked rustc bodies. No prior binding lists.
CASES = {
    "seq": (0x2f92360, 443, 0x1817),
    "field": (0x2f96fe0, 230, 0x1731),
    "code_line": (0x38dc850, 1101, 1156),
    "slot_line": (0x38dcca0, 1156, 0),
    "account_line": (0x38dd130, 1438, 0),
    "encode": (0x3916360, 441, 0),
    "decode": (0x3916520, 834, 0)
}
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True


def digest(data):
    return sha256(data).hexdigest()


def encoded(value):
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()


def check(condition, label):
    if not condition:
        raise ValueError(label)


def instructions(raw, start=0):
    ins = list(MD.disasm(bytes(raw), start))
    check(sum(i.size for i in ins) == len(raw), ("partial decoding", hex(start)))
    return ins


def fixed(raw, mask):
    out = bytearray(raw)
    for pos in mask:
        check(0 <= pos <= len(raw)-4, "mask extent")
        out[pos:pos+4] = bytes(4)
    return bytes(out)


def addresses(raw, start):
    """Map the last four bytes of a PC-relative instruction to its referent."""
    result = {}
    for ins in instructions(raw, start):
        end = ins.address + ins.size
        if ins.bytes[0] in (0xe8, 0xe9) and ins.size == 5:
            result[end-4-start] = ins.operands[0].imm
        elif any(o.type == cs.x86.X86_OP_MEM and o.mem.base == cs.x86.X86_REG_RIP
                 for o in ins.operands) and ins.disp_offset+4 == ins.size:
            result[end-4-start] = end + ins.disp
    return result


def source(name, rec):
    _, size, off = CASES[name]
    folder = PROBES[name][0].split("/")[0]
    path = Path("research/work-items") / ("RE-009-i3910-" + folder) / "bodies.bin"
    raw = path.read_bytes()[off:off+size]
    check(len(raw) == size and digest(raw) == rec["sha256"], "raw rustc function")
    return raw


class Image:
    """Expose separate FDEs, relocation metadata and non-code sections only."""
    def __init__(self, data):
        check(digest(data) == DIGEST, "wrong #115 ELF")
        # Require the real extent and header index checks used by make fde-index.
        sys.path.insert(0, str(Path("tools").resolve()))
        from fde_extents import fde_extents
        _, rows, _ = fde_extents(data)
        elf = ELFFile(io.BytesIO(data))
        by_length = collections.defaultdict(list)
        self.rows = {}
        self.by_length = by_length
        self.lines = {}
        self.spans = [(a, a+n) for a, n, _ in CASES.values()]
        self.sections = {}
        for key in ("text", "data", "rodata", "data.rel.ro", "got", "gcc_except_table",
                    "eh_frame", "eh_frame_hdr", "rela.dyn", "plt"):
            sec = elf.get_section_by_name("."+key)
            self.sections[key] = (sec["sh_addr"], sec.data())
        # Erase all caller bytes in the only code copy the resolver retains.
        base, text = self.sections["text"]
        hidden = bytearray(text)
        for a, b in self.spans:
            hidden[a-base:b-base] = b"\xcc"*(b-a)
        self.sections["text"] = (base, hidden)
        for row in rows:
            start, end = row["start"], row["end"]
            self.rows[start] = {k: row[k] for k in ("end", "fde")}
            if row["section"] == ".text" and all(end <= a or start >= b for a, b in self.spans):
                by_length[end-start].append(start)
        for start, size, _ in CASES.values():
            check(self.rows[start]["end"] == start + size, "caller FDE length")
        # R_X86_64_RELATIVE. This also covers the local runtime GOT entries.
        self.rel = {at:dest for at, kind, dest in struct.iter_unpack("<QQq", self.sections["rela.dyn"][1])
                    if kind == 8}
        sec = elf.get_section_by_name(".rela.plt")
        symbols = elf.get_section(sec["sh_link"])
        slot = one((r["r_offset"] for r in sec.iter_relocations() if r["r_info_type"] == 7
                    and symbols.get_symbol(r["r_info_sym"]).name == "_Unwind_Resume"), "resume JUMP_SLOT")
        base, plt = self.sections["plt"]
        self.resume = one((base+i for i in range(0, len(plt), 16) if plt[i:i+2] == b"\xff\x25" and
                           base+i+6 + struct.unpack_from("<i", plt, i+2)[0] == slot), "resume PLT")

    def read(self, address, length):
        check(not any(address < b and address+length > a for a, b in self.spans), "caller read")
        for base, data in self.sections.values():
            p = address-base
            if 0 <= p <= len(data)-length:
                return data[p:p+length]
        raise ValueError(("unmapped", hex(address), length))

    def section(self, name, va):
        base, data = self.sections[name]
        return base <= va < base + len(data)

    def code(self, pc):
        return self.read(pc, self.rows[pc]["end"]-pc)

    def refs(self, pc):
        if pc not in self.lines:
            self.lines[pc] = addresses(self.code(pc), pc)
        return self.lines[pc]

    def candidates(self, body, masks):
        wanted = fixed(body, masks)
        return [pc for pc in self.by_length[len(body)] if fixed(self.code(pc), masks) == wanted]

    def got(self, va):
        return one((at for at, dest in self.rel.items() if dest == va and self.section("got", at)),
                   ("unique GOT slot", hex(va)))

    def unique(self, key, needle):
        base, data = self.sections[key]
        i = data.find(needle)
        check(i != -1 and data.find(needle, i+1) == -1, ("nonunique data", key))
        return base+i

    def location(self, va, suffix, line, column):
        length, x, y = struct.unpack("<QII", self.read(va+8, 16))
        check((x, y) == (line, column) and 0 < length <= 512, "Location line/column")
        path = self.read(self.rel[va], length)
        check(path.endswith(b"/"+suffix.encode()), "Location file")
        return {"suffix": suffix, "line": line, "column": column,
                "length": length, "file_sha256": digest(path)}


def witnesses(elf):
    """Locate disjoint, previously compiled witnesses by code, without VAs."""
    all_hits = {}
    for label, desc in json.loads((HERE / "anchors.json").read_text(encoding="utf-8")).items():
        s = desc["source"]
        data = Path(s["path"]).read_bytes()
        check(s["encoding"] in ("binary", "hex"), "witness encoding")
        if s["encoding"] == "hex":
            data = bytes.fromhex(data.decode())
        p = s.get("offset", 0)
        body = data[p:p+s["length"]]
        check(digest(body) == s["body_sha256"], ("witness source changed", label))
        hits = elf.candidates(body, desc["mask"])
        check(hits, ("missing helper", label))
        all_hits[label] = hits
    return all_hits


def table_candidates(elf, obj):
    """Require every vtable slot to point to the compiler's method shape."""
    methods = obj["methods"]
    raw = bytes.fromhex(obj["raw"])
    choices = []
    for method in methods:
        body = bytes.fromhex(method["raw"])
        choices.append(set(elf.candidates(body, method["mask"])))
    first = methods[0]["offset"]
    return [p-first for p, dest in elf.rel.items()
            if dest in choices[0] and elf.section("data.rel.ro", p-first)
            and elf.read(p-first, len(raw)) == raw
            and all(elf.rel.get(p-first+item["offset"]) in c
                    for item, c in zip(methods, choices, strict=True))]


def field_switch(elf, raw, addends):
    """Search by the PC32 equations, with no input pointer into the switch."""
    start = CASES["field"][0]
    offsets = [v-4*i for i, v in enumerate(addends)]
    boundaries = {ins.address for ins in instructions(raw)}
    check(len(offsets) == 9 and set(offsets) <= boundaries, "switch targets")
    base, ro = elf.sections["rodata"]
    words = array.array("i", ro[:len(ro)//4*4])
    if sys.byteorder == "big":
        words.byteswap()
    i = one((i for i, v in enumerate(words) if base+4*i+v == start+offsets[0] and
             all(base+4*i+words[i+j] == start+delta for j, delta in enumerate(offsets))), "switch")
    return base+4*i, offsets


def prediction(elf, compiler):
    """Each witness is disjoint. Field offsets below belong to those witnesses."""
    hits = witnesses(elf)
    out = {name: v[0] for name, v in hits.items() if len(v) == 1}
    selected = {}

    def choose(label, predicate):
        out[label] = one((v for v in hits[label] if predicate(elf.refs(v))), label)

    # Two other serializers in the same family select the same JSON writer,
    # hex vector routine and grow helper. The string and binary MessagePack
    # paths remain distinct.
    money, nonce, code = [elf.refs(out[n]) for n in ("balance", "nonce", "code_hash")]
    check(money[0x5b] == money[0xce] == code[0x58] == code[0x184] ==
          nonce[0x58] == out["escape"], "JSON map writer")
    check(nonce[0x81] == out["decimal"], "u64 decimal")
    simd = code[0x172]
    choose("address", lambda r: r[0x29f] == simd and r[0x2b5] == out["escape"])
    choose("b256", lambda r: r[0xb5] == simd and r[0xcb] == out["escape"])
    choose("hex", lambda r: r[0x8a] == simd)
    hex_pair = elf.refs(out["hex_sibling"])
    check(hex_pair[0x4f] == hex_pair[0x1a9] == out["hex"] and hex_pair[0x64] == out["write_str"],
          "hex and MessagePack")
    check(money[0x113] == nonce[0xf7] == code[0x146] == hex_pair[0x23a] == out["reserve"],
          "ordinary reserve")
    for metric in hits["metric"]:
        refs = elf.refs(metric)
        check((refs[0xfe], refs[0x124]) == (out["write_line"], out["reserve_line"]), "LF reserve")
        check((refs[0x1b], refs[0x71], refs[0x140]) ==
              tuple(elf.got(out[k]) for k in ("malloc", "sdallocx", "handle_error")), "allocator ABI")
    check(elf.refs(out["reserve"])[0x60] == hex_pair[0x12b] != elf.refs(out["reserve_line"])[0x60],
          "finish_grow split")
    choose("io_sibling", lambda r: r[0x135] == r[0x186] == r[0x1c5] == out["io_drop"])

    # Select the distinct SeqDeserializer error copy by its visitor.
    choose("sequence", lambda r: r[0x58] == out["visit_u8"])
    seq = elf.refs(out["sequence"])
    check(seq[0x194] == elf.got(out["panic_add"]), "overflow slot")
    out["seq_location"] = seq[0x18e]
    out["empty_hash"] = elf.unique("rodata", bytes.fromhex(compiler["seq"]["relocations"][0]["object"]["raw"]))
    acct = elf.refs(out["compact_account"])
    for name, pos in (("high", 0x67), ("low", 0x6f), ("b", 0x104), ("n", 0x14a), ("c", 0x1f5)):
        out[name] = acct[pos]
    check(acct[0x111] == acct[0x157] == acct[0x202] == out["write_str"], "account map keys")
    check(elf.read(out["low"], 16)+elf.read(out["high"], 16) == elf.read(out["empty_hash"], 32),
          "two halves of the empty hash")

    def objects(label):
        return [r["object"] for r in compiler[label]["relocations"] if "object" in r]

    # U256 format and error tables have many equal-shape copies. The same
    # specialization in the separate JSON entry helper supplies the selectors.
    check(money[0x92] == out["lower_hex"] and money[0xb5] == elf.got(out["fmt_write"]) and
          money[0x141] == elf.got(out["unwrap_failed"]), "formatting calls")
    out.update(stack_table=money[0x9e], quantity=money[0xa5], unwrap_message=money[0x123],
               error_table=money[0x12a], quantity_location=money[0x131])

    # Find the disjoint pair with the same Bytes range failure message, table
    # shape and panic. Use only their common descriptor and formatter.
    payload = one((x for x in objects("encode") if "methods" in x), "static Bytes")
    tables = set(table_candidates(elf, payload))
    msg = one((x for x in objects("encode") if set(x) == {"raw"}), "range message")
    out["range"] = elf.unique("rodata", bytes.fromhex(msg["raw"]))
    copies = []
    for pc in elf.by_length[1299]:
        refs = elf.refs(pc)
        if (refs.get(0x2cf) in tables and refs.get(0x486) == out["range"]
                and refs.get(0x498) == elf.got(out["panic_fmt"])):
            copies.append(pc)
    hits["slices"] = copies
    copies = [pc for pc in copies if elf.refs(pc)[0x468] == out["debug_len"]]
    check(len(copies) == 2, ("Bytes siblings", copies))
    selected["slices"] = list(map(hex, copies))
    for role, pos in (("static_bytes", 0x2cf), ("debug_len", 0x468), ("bytes_location", 0x48d)):
        addr = one({elf.refs(pc)[pos] for pc in copies}, role)
        check(out.setdefault(role, addr) == addr, role)

    # The sharing is visible outside the database. The new_legacy constructor
    # names two unique local GOT entries and a direct OnceLock initializer.
    legacy = elf.refs(out["new_legacy"])
    check(legacy[0x114] == legacy[0x161] and legacy[0x166] == out["initialize"], "default bytecode")
    out["default"] = elf.rel[legacy[0x114]]
    check(elf.read(out["default"], 16) == struct.pack("<QQ", 0, 3), "default static")
    out["analysis"] = elf.rel[legacy[0x3e]]
    check(len(elf.code(out["analysis"])) == 1346, "REVM legacy analysis extent")
    for pos, l, c in ((544, 48, 9), (1134, 51, 9), (1143, 55, 45), (1163, 57, 23)):
        address = elf.refs(out["analysis"])[pos]
        elf.location(address, "revm-bytecode/src/legacy/analysis.rs", l, c)

    # These callee candidates come from the new ET_REL decoder itself.
    # The Arc drop has four copies. Only one has both the same message AND
    # Location as a matching transaction-envelope drop, twice.
    for row in compiler["decode"]["relocations"]:
        if "helper" not in row:
            continue
        role = "custom" if "6custom" in row["symbol"] else "bytecode_drop"
        h = row["helper"]
        hits[role] = elf.candidates(bytes.fromhex(h["raw"]), h["mask"])
    out["custom"] = one(hits["custom"], "custom error")
    pairs = []
    for arc in hits["bytecode_drop"]:
        r = elf.refs(arc)
        for tx in hits["tx_drop"]:
            q = elf.refs(tx)
            if r[78] == r[150] == q[0x2ed] == q[0x320] and r[85] == r[157] == q[0x2f4] == q[0x327]:
                pairs.append((arc, tx))
    out["bytecode_drop"], out["tx_drop"] = one(pairs, "shared panic pair")
    field = compiler["field"]
    out["switch"], selected["branches"] = field_switch(
        elf, source("field", field), field["relocations"][0]["object"]["jump_addends"])
    out["resume"] = elf.resume
    selected["candidates"] = {k: list(map(hex, v)) for k, v in hits.items()}
    selected["chosen"] = {k: hex(v) for k, v in out.items()}
    selected["simd"] = hex(simd)
    return out, selected


# Match names from the compiling object, including section-symbol references.
# Names alone do not select a copy. prediction() supplies disjoint bindings.
GOT = {
    "malloc": "malloc", "sdallocx": "sdallocx", "handle_alloc_error": "alloc_error",
    "12handle_error": "handle_error", "panic_in_cleanup": "panic_in_cleanup",
    "panic_const_add_overflow": "panic_add", "error5Error6syntax": "json_syntax",
    "error5Error2io": "json_io", "3fmt5write": "fmt_write", "unwrap_failed": "unwrap_failed",
    "9panic_fmt": "panic_fmt", "default_ref7DEFAULT": "default", "analyze_legacy": "analysis",
}
CALLS = {
    "Visitor8visit_u8": "visit_u8", "frame..Key": "address", "frame..key..Key": "b256",
    "frame5write": "write_line", "std..io..error..Error": "io_drop",
    "serialize_entry": "entry", "format_escaped_str": "escape", "hex12encode_inner": "hex",
    "str9write_str": "write_str", "code6binary": "binary", "9any_inner": "bytes_reader",
    "Error$GT$6custom": "custom", "once_lock": "initialize", "BytecodeInner": "bytecode_drop",
    "do_reserve_and_handle": "capacity", "_Unwind_Resume": "resume",
}


def role_for_data(row):
    data = row["object"]
    if "suffix" in data:
        return {"serde_core/src/de/value.rs": "seq_location", "bytes/src/bytes.rs": "bytes_location",
                "ruint/src/support/serde.rs": "quantity_location"}[data["suffix"]]
    if "jump_addends" in data:
        return "switch"
    if "methods" in data:
        return {5: "static_bytes", 3: "stack_table", 1: "error_table"}[len(data["methods"])]
    if "callback_size" in data:
        if "LowerHex" in row["symbol"]:
            return "lower_hex"
        check("5Debug" in row["symbol"], "debug formatter")
        return "debug_len"
    value = bytes.fromhex(data["raw"])
    if len(value) == 1:
        return value.decode("ascii")
    if len(value) == 16:
        return {".LCPI6_0": "high", ".LCPI6_1": "low"}[row["symbol"]]
    return {6: "quantity", 32: "empty_hash", 43: "unwrap_message", 34: "range"}[len(value)]


def roles(rec):
    names = []
    pending = None
    for r in rec["relocations"]:
        if r["type"] == 2:
            role = role_for_data(r)
            if role in ("b", "n", "c"):
                check(pending is None, "unmatched key")
                pending = role
        else:
            nameset = {4: CALLS, 9: GOT}[r["type"]]
            role = one((v for k, v in nameset.items() if k in r["symbol"]), r["symbol"])
            if role == "entry":
                role = {"b": "balance", "n": "nonce", "c": "code_hash"}[pending]
                pending = None
            if role == "capacity":
                role = {"frame": "reserve", "lf": "reserve_line"}[r["instance"]]
        names.append(role)
    check(pending is None, "last key not serialized")
    return names


def data_proof(elf, role, obj, addr):
    if "suffix" in obj:
        return elf.location(addr, **obj)
    if "callback_size" in obj:
        return {"compiler_extent": obj["callback_size"], "linked_extent": len(elf.code(addr))}
    if "jump_addends" in obj:
        return {"bytes": elf.read(addr, 4*len(obj["jump_addends"])).hex()}
    raw = bytes.fromhex(obj["raw"])
    check(raw == elf.read(addr, len(raw)), ("data bytes", role))
    result = {"bytes": len(raw)}
    if "methods" in obj:
        choices = table_candidates(elf, obj)
        check(addr in choices, ("method evidence", role))
        result["table_candidates"] = len(choices)
        methods = []
        for m in obj["methods"]:
            slot = addr+m["offset"]
            callee = elf.rel[slot]
            code = elf.code(callee)
            expected = bytes.fromhex(m["raw"])
            check(fixed(code, m["mask"]) == fixed(expected, m["mask"]), "method")
            methods.append({"slot": hex(slot), "callee": hex(callee), "extent": len(code),
                            "method_mask": m["mask"], "sha256": digest(code)})
        result["methods"] = methods
    return result


def place(elf, name, rec, bindings, report):
    raw = source(name, rec)
    output = bytearray(raw)
    start = CASES[name][0]
    sites = {ins.address+ins.size-4: ins for ins in instructions(raw)}
    rows, occupied, symbols = [], set(), {}
    for field, role in zip(rec["relocations"], roles(rec), strict=True):
        pos, kind = field["offset"], field["type"]
        ins = sites[pos]
        check(field["addend"] == -4 and u32(raw, pos) == 0, "caller field")
        region = set(range(pos, pos+4))
        check(not occupied.intersection(region), "overlap")
        occupied.update(region)
        if kind == 4:
            check(ins.bytes[0] == 0xe8 and ins.size == 5, "PLT32 call")
        else:
            check(ins.disp_offset+4 == ins.size and any(op.type == cs.x86.X86_OP_MEM
                  and op.mem.base == cs.x86.X86_REG_RIP for op in ins.operands), "RIP displacement")
            opcode = "pcmpeqb" if role in ("low", "high") else "lea"
            check(ins.mnemonic == opcode if kind == 2 else ins.mnemonic in ("call", "mov"),
                  ("reference opcode", role))
        value = bindings[role]
        if "helper" in field:
            h = field["helper"]
            check(fixed(elf.code(value), h["mask"]) == fixed(bytes.fromhex(h["raw"]), h["mask"]),
                  ("same-build callee", role))
        if kind == 2:
            evidence = data_proof(elf, role, field["object"], value)
            check(report.setdefault(role, evidence) == evidence, "data copy")
        dest = elf.got(value) if kind == 9 else value
        check(symbols.setdefault(field["symbol"], dest) == dest, "split binding")
        struct.pack_into("<i", output, pos, dest + field["addend"] - (start+pos))
        rows.append({"offset": pos, "role": role, "referent": hex(value), "destination": hex(dest),
                     "instruction": hex(start+ins.address), "width": 4, "type": kind,
                     "linked_bytes": output[ins.address:pos+4].hex()})
    linked = addresses(output, start)
    check(all(linked[r["offset"]] == int(r["destination"], 16) for r in rows), "Capstone round trip")
    return raw, bytes(output), rows


def unwind(elf, rec, start, personality):
    """Link the compiler FDE using the header index and disjoint section evidence."""
    fde = elf.rows[start]["fde"]
    cie = bytearray.fromhex(rec["cie"])
    if rec["lsda"]:
        # The CIE contains DW_EH_PE_indirect pcrel sdata4.
        check(cie[18:23] == b"\x9b\0\0\0\0", "personality encoding")
        ptr = one((p for p, d in elf.rel.items() if d == personality and elf.section("data", p)),
                  "personality slot")
        base, section = elf.sections["eh_frame"]
        i = section.find(cie[:19])
        matches = []
        while i >= 0:
            struct.pack_into("<i", cie, 19, ptr-base-i-19)
            if section[i:i+len(cie)] == cie:
                matches.append(base+i)
            i = section.find(cie[:19], i+1)
        cie_at = one(matches, "Rust CIE")
        struct.pack_into("<i", cie, 19, ptr-cie_at-19)
    else:
        cie_at = elf.unique("eh_frame", cie)
    check(elf.read(cie_at, len(cie)) == cie, "CIE")
    out = bytearray.fromhex(rec["fde"])
    # The following header-indexed record gives the available length. rustc
    # may end the input section with four additional DW_CFA_nop bytes.
    end = min(v["fde"] for v in elf.rows.values() if v["fde"] > fde)
    size = end-fde
    trim = len(out)-size
    check(trim in (0, 4) and out[size:] == bytes(trim), "FDE padding")
    del out[size:]
    struct.pack_into("<IIi", out, 0, len(out)-4, fde+4-cie_at, start-fde-8)
    lsda = bytes.fromhex(rec["lsda"])
    if lsda:
        lsda_at = elf.unique("gcc_except_table", lsda)
        struct.pack_into("<i", out, 17, lsda_at-fde-17)
    return {"cie": hex(cie_at), "cie_bytes": cie.hex(), "fde": hex(fde), "fde_bytes": out.hex(),
            "discarded_trailing_nops": trim, "lsda": hex(lsda_at) if lsda else None,
            "lsda_size": len(lsda)}


def incoming(elf):
    edges = [
        (0x3d4acf0, 0x3d4af52, 0x3d48330), (0x3d48330, 0x3d4837b, 0x3262b90),
        (0x3262b90, 0x32631ee, "field"), (0x3262b90, 0x32633b9, "field"),
        (0x3262b90, 0x3263aa6, "seq"),
        (0x3d48af0, 0x3d48e40, 0x452a3e0), (0x452a3e0, 0x452a51c, "code_line"),
        (0x3d49270, 0x3d49660, 0x452a5c0), (0x452a5c0, 0x452a6fc, "slot_line"),
        (0x3d49a60, 0x3d49dbb, 0x452a200), (0x452a200, 0x452a33c, "account_line"),
        (0x3d48af0, 0x3d48ece, "encode"), (0x3d48af0, 0x3d48fed, "encode"),
        (0x3d48830, 0x3d488d8, 0x3d484f0), (0x3d4b410, 0x3d4b675, 0x3d484f0),
        (0x3d484f0, 0x3d48536, "decode"),
    ]
    records = []
    for caller, site, expected in edges:
        dest = CASES[expected][0] if isinstance(expected, str) else expected
        raw = elf.read(site, 5)
        check(raw[0] == 0xe8 and elf.refs(caller).get(site-caller+1) == dest, "incoming call")
        records.append({"start": hex(caller), "site": hex(site), "raw": raw.hex(), "callee": hex(dest)})
    return records


def predict_all(elf, compiler):
    links, report = prediction(elf, compiler)
    data, bodies, frames = {}, {}, {}
    for name, (start, _, _) in CASES.items():
        bodies[name] = place(elf, name, compiler[name], links, data)
        frames[name] = unwind(elf, compiler[name], start, links["personality"])
    report["incoming"] = incoming(elf)
    report["data"] = data
    return bodies, frames, report


def reject_difference(name, candidate, reference):
    if candidate != reference:
        diff = next((i for i, (x, y) in enumerate(zip(candidate, reference)) if x != y),
                    min(len(candidate), len(reference)))
        raise ValueError((name, hex(diff), "comparison failed"))


def must_fail(fn, *args):
    try:
        fn(*args)
    except ValueError:
        return
    raise ValueError(("accepted control", fn.__name__))


def bit_flips(data, target):
    test = bytearray(data)
    for i in range(len(test)):
        test[i] ^= 1
        must_fail(reject_difference, "bit", test, target)
        test[i] ^= 1
    return len(data)


def compare(data, image, prediction, compiler):
    """Only this pass compares to the held-out .text and linked frame records."""
    bodies, frames, report = prediction
    sec = ELFFile(io.BytesIO(data)).get_section_by_name(".text")
    bytediff = sec["sh_offset"] - sec["sh_addr"]
    placed = bytearray()
    results = []
    counts = collections.Counter()
    for label, (va, n, _) in CASES.items():
        raw, candidate, refs = bodies[label]
        offset = va + bytediff
        target = data[offset:offset+n]
        reject_difference(label, candidate, target)
        must_fail(image.read, va, n)
        counts["caller_reads_denied"] += 1
        counts["code_bit_flips"] += bit_flips(candidate, target)
        for control in (target[1:], target[:-1], data[offset+1:offset+n+1]):
            must_fail(reject_difference, "boundary", candidate, control)
            counts["extent_or_shift"] += 1
        for field in refs:
            pos = field["offset"]
            destination = int(field["destination"], 16)
            controls = [("shifted_fields", destination+1)]
            if field["type"] == 9:
                controls.append(("GOT_referent_instead_of_slot", int(field["referent"], 16)))
            else:
                family = report["candidates"].get(field["role"], [])
                controls.extend(("alternative_copies", int(x, 16)) for x in family
                                if int(x, 16) != destination)
            for reason, alternate in controls:
                corrupt = bytearray(candidate)
                struct.pack_into("<i", corrupt, pos, alternate-va-pos-4)
                must_fail(reject_difference, reason, corrupt, target)
                counts[reason] += 1
        frame = frames[label]
        fde = bytes.fromhex(frame["fde_bytes"])
        native = image.read(int(frame["fde"], 16), len(fde))
        reject_difference("FDE", fde, native)
        counts["fde_bit_flips"] += bit_flips(fde, native)
        if frame["lsda"]:
            table = bytes.fromhex(compiler[label]["lsda"])
            linked = image.read(int(frame["lsda"], 16), len(table))
            reject_difference("LSDA", table, linked)
            counts["lsda_bit_flips"] += bit_flips(table, linked)
        equal = sum(x == y for x, y in zip(raw, target, strict=True))
        print(f"{va:#x} {label} raw={equal}/{n} fields={len(refs)} placed={n}/{n} "
              f"FDE={len(fde)} LSDA={frame['lsda_size']}")
        results.append({"name": label, "start": hex(va), "end": hex(va+n),
                        "offset": len(placed), "length": n, "raw_equal": equal,
                        "placed_equal": n, "residual_offsets": [], "frame": frame,
                        "raw_sha256": digest(raw), "placed_sha256": digest(candidate),
                        "target_sha256": digest(target), "fields": refs})
        placed.extend(candidate)

    # Falsify two selection rules independently of byte comparison.
    addends = list(compiler["field"]["relocations"][0]["object"]["jump_addends"])
    addends[0] += 1
    must_fail(field_switch, image, bodies["field"][0], addends)
    counts["switch_mutants"] += 1
    for label in ("seq_location", "quantity_location", "bytes_location"):
        loc = report["data"][label]
        must_fail(image.location, int(report["chosen"][label], 16), loc["suffix"],
                  loc["line"]+1, loc["column"])
        counts["location_mutants"] += 1

    comparison = dict(artifact_sha256=DIGEST, controls=dict(counts), records=results, evidence=report,
                      compiler_sha256=digest(encoded(compiler)), placed_sha256=digest(placed))
    total = sum(r["raw_equal"] for r in results)
    print(f"raw={total}/{len(placed)} placed={len(placed)}/{len(placed)} "
          f"masks=0 fields={counts['shifted_fields']} new_windows=0")
    print("controls", json.dumps(dict(counts), sort_keys=True))
    print("placed.bin sha256", digest(placed))
    return {"placed.bin": placed, "comparison.json": encoded(comparison)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="write local packet outputs")
    args = parser.parse_args()
    data = Path("artifacts/node/115/hl-node").read_bytes()
    image = Image(data)
    print("node115", DIGEST, "pyelftools", elftools.__version__, "capstone", cs.__version__)
    compiler = json.loads((HERE / "compiler.json").read_text(encoding="utf-8"))
    predicted = predict_all(image, compiler)
    outputs = compare(data, image, predicted, compiler)
    for name, value in outputs.items():
        path = HERE / name
        if args.write:
            path.write_bytes(value)
        else:
            reject_difference(name, value, path.read_bytes())


if __name__ == "__main__":
    main()
