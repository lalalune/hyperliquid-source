#!/usr/bin/env python3
"""Independent whole-FDE comparison for RE-009 #3910. Never execute the ELF."""
from collections import Counter, deque
import argparse
import hashlib
import json
import re
from pathlib import Path
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as unwind
from unwind_compare_115 import require
from slices import compare_slices
import predict

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x5828A30, 0x5828F7B
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
MD.detail = True

# Label, compiler symbol fragment, kind, relocation target, ultimate callee.
# Each is an observed placement hypothesis. The code under test is never
# read to fill a compiler displacement. GOT slots are checked independently.
DEST = {
    "clock": ("Timespec3now", 4, 0x5C842E0, 0x5C842E0),
    "create": ("rocksdb_writebatch_create", 9, 0x64E7390, 0x5D34A00),
    "entry": ("14or_insert_with", 4, 0x51EB190, 0x51EB190),
    "alloc": ("_rjem_malloc", 9, 0x64DF480, 0x6355830),
    "free": ("_rjem_sdallocx", 9, 0x64DF4A0, 0x635DE30),
    "key": ("7row_key", 4, 0x57C48F0, 0x57C48F0),
    "utc": ("3Utc3now", 9, 0x64E0990, 0x1629690),
    "writer": ("4Sink4send", 4, 0x4E3A980, 0x4E3A980),
    "encode": ("9serialize", 4, 0x5AF60D0, 0x5AF60D0),
    "io": ("drop_in_place$LT$std..io..error..Error", 4, 0x57E1970, 0x57E1970),
    "put": ("rocksdb_writebatch_put", 9, 0x64E7398, 0x5D34A50),
    "destroy": ("rocksdb_writebatch_destroy", 9, 0x64E6F80, 0x5D3A910),
    "write": ("5write17", 4, 0x58287C0, 0x58287C0),
    "release": ("drop_in_place$LT$probe..BlockAndReceipts", 4, 0x57E3180, 0x57E3180),
    "oom": ("raw_vec12handle_error", 9, 0x64DF498, 0x141E264),
    "unwind": ("_Unwind_Resume", 4, 0x63F0A50, 0x63F0A50),
    "panic": ("panic_in_cleanup", 9, 0x64DF4C0, 0x1680CAB),
}
LABEL = {value[2]: key for key, value in DEST.items()}


def only(values, what):
    got = list(values)
    require(len(got) == 1, f"{what} needs one record, got {len(got)}")
    return got[0]


def digest(body):
    return hashlib.sha256(body).hexdigest()


def section(image, name):
    s = image.secs[name]
    return s["address"], image.data[s["offset"]:s["offset"] + s["size"]]


def unwind_plt(image):
    names = [item[0] for item in image._symtab(".dynsym", ".dynstr")]
    slots = struct.iter_unpack("<QQq", section(image, ".rela.plt")[1])
    slot = only((at for at, info, add in slots if info & 0xffffffff == 7 and add == 0
                 and names[info >> 32] == "_Unwind_Resume"), "unwind dynamic import")
    base, text = section(image, ".plt")
    return only((base + p for p in range(0, len(text), 16) if text[p:p + 2] == b"\xff\x25"
                 and base + p + 6 + struct.unpack_from("<i", text, p + 2)[0] == slot),
                "unwind PLT stub")


def allocation_edges(image):
    # The 16-byte pair allocation fails through raw_vec::handle_error.
    # A Box-based vec! goes straight to handle_alloc_error instead.
    entry = 0x141E264
    ins = list(MD.disasm(image.body(entry, image.fdes[entry]["end"] - entry), entry))
    require(len(ins) == 6 and mnemonic(ins[2]) == "test rdi, rdi"
            and mnemonic(ins[3]) == "jne 0x141e273", "allocation veneer")
    result = []
    for call, slot, dest in [(ins[4], 0x64DF6B0, 0x141E280), (ins[5], 0x64DF490, 0x141E251)]:
        require(call.bytes[:2] == b"\xff\x15" and call.address + call.size + call.disp == slot
                and image.slots[slot] == hex(dest), "allocation edge")
        result.append(dict(call=hex(call.address), slot=hex(slot), destination=hex(dest)))
    return result


def destinations(image):
    require(len(LABEL) == len(DEST), "duplicate destinations")
    sb = section(image, ".rela.dyn")[1]
    rels = {at: add for at, info, add in struct.iter_unpack("<QQq", sb) if info == 8}
    out = {}
    for label, (symbol, kind, dest, target) in DEST.items():
        rec = dict(fragment=symbol, relocation=kind, destination=hex(dest), callee=hex(target))
        if kind == 9:
            require(rels.get(dest) == target, f"{label} GOT")
        else:
            require(kind == 4 and dest == target, f"{label} PLT32")
        if label == "unwind":
            require(unwind_plt(image) == target, "unwind import address")
        else:
            fde = image.fdes[target]
            n = fde["end"] - target
            rec.update(size=n, sha256=digest(image.body(target, n)))
        out[label] = rec
    return out


def decode(body, origin):
    ins = list(MD.disasm(body, origin))
    require(sum(i.size for i in ins) == len(body), "incomplete instruction stream")
    addresses = {i.address for i in ins}
    for i in ins:
        if i.mnemonic.startswith("j"):
            require(i.operands[0].type == capstone.x86.X86_OP_IMM
                    and i.operands[0].imm in addresses, "jump outside FDE or into instruction")
    return ins


def mnemonic(i):
    return f"{i.mnemonic} {i.op_str}".rstrip()


def owner(image):
    sites = {
        0x51D04D1: "lea rdi, [rsp + 0x288]", 0x51D04D9: "mov esi, 0x17",
        0x51D04E1: "call 0x57c5cf0", 0x51D04EE: "lea rdx, [rsp + 0x288]",
        0x51D04F9: "call 0x5b57a00",
        0x5B57A0D: "mov rbx, rdx", 0x5B57A13: "mov r14, rdi",
        0x5B57ACC: "mov rdi, r14", 0x5B57ACF: "add rdi, 0x1f0",
        0x5B57AD6: "mov edx, 0xf8", 0x5B57ADB: "mov rsi, rbx", 0x5B57ADE: "call r15",
        0x5B57874: "mov r14, rdi", 0x5B5798B: "add r14, 0x1f0",
        0x5B57992: "lea r15, [rsp + 0x20]", 0x5B57997: "mov edx, 0x3e0",
        0x5B5799C: "mov rdi, r15", 0x5B5799F: "mov rsi, qword ptr [rsp]",
        0x5B579A9: "mov rdi, r14", 0x5B579AC: "mov rsi, r15", 0x5B579AF: "call 0x5828a30",
    }
    outer = only((a for a, f in image.fdes.items() if a <= 0x51D04E1 < f["end"]), "outer")
    records = {}
    for start in [outer, 0x5B57A00, 0x5B57860]:
        body = image.body(start, image.fdes[start]["end"] - start)
        ins = decode(body, start)
        for i in ins:
            if i.address in sites:
                require(mnemonic(i) == sites[i.address], f"caller site {i.address:#x}")
                records[hex(i.address)] = dict(start=hex(start), raw=i.bytes.hex(),
                                               instruction=mnemonic(i))
    require(len(records) == len(sites), "caller site count")
    return records


def native_calls(body):
    out = {}
    for i in decode(body, START):
        if i.mnemonic != "call":
            continue
        end = i.address + i.size
        target = end + int.from_bytes(i.bytes[-4:], "little", signed=True)
        require(target in LABEL, f"unknown native edge at {i.address:#x}")
        label = LABEL[target]
        expected = b"\xe8" if DEST[label][1] == 4 else b"\xff\x15"
        require(i.bytes[:-4] == expected, "native call kind")
        out[i.address - START] = label
    require(len(out) == 29, "native call count")
    return out


def extract(folder):
    functions = []
    for path in sorted(folder.glob("*.o")):
        obj = unwind.Object(path.read_bytes())
        for names, idx, off, size in obj.functions():
            functions.append((path.name, obj, names, idx, off, size))
    return functions


def project(entry):
    file, obj, names, idx, off, size = entry
    body, fields = obj.body(idx, off, size)
    rel = obj.relocations(idx)
    raw = []
    for at, width in fields:
        kind, sym, addend = rel[off + at]
        raw.append(dict(offset=at, width=width, kind=kind, symbol=obj.symbol(sym), addend=addend))
    frame = obj.frame(idx, off)
    return dict(file=file, symbols=names, section=obj.section_name(idx), offset=off,
                body_sha256=digest(body), size=len(body), relocations=raw, unwind=frame), body


def role(symbol):
    def include(fragment):
        if fragment.startswith(("rocksdb_", "_rjem_", "_Unwind_")):
            return symbol == fragment
        return symbol.startswith(("_ZN", "_R")) and fragment in symbol
    return only((key for key, val in DEST.items() if include(val[0])), f"symbol {symbol}")


def place(body, fields, edges):
    by_at = {x["offset"]: x for x in fields}
    require(len(by_at) == len(fields) == 29, "compiler relocation count")
    result, symbols, calls = bytearray(body), {}, {}
    for i in decode(body, START):
        if i.mnemonic != "call":
            continue
        at = i.address + i.size - START - 4
        require(at in by_at, "missing compiler call field")
        x = by_at.pop(at)
        require(x["width"] == 4 and x["addend"] == -4 and not any(body[at:at + 4]),
                "field width, addend or raw bytes")
        label = role(x["symbol"])
        require(symbols.setdefault(label, x["symbol"]) == x["symbol"], "symbol alias")
        kind, dest = edges[label]
        opcode = b"\xe8" if kind == 4 else b"\xff\x15"
        require(kind == x["kind"] and i.bytes[:-4] == opcode, "object call relocation")
        struct.pack_into("<i", result, at, dest + x["addend"] - (START + at))
        calls[i.address - START] = label
    require(not by_at and set(symbols) == set(DEST), "unconsumed relocation or missing symbol")
    return bytes(result), calls

# Compare control-transfer order independently of bytes. Move, stack and
# compare operands between these sites remain part of the byte comparison.
INVERSE = {
    "jne": "je", "jae": "jb", "ja": "jbe", "jg": "jle", "jge": "jl",
    "jns": "js", "jno": "jo",
}


def flow(body, calls, frame):
    code = {i.address - START: i for i in decode(body, START)}
    landing = {}
    for begin, length, pad, action in frame["sites"]:
        if not pad:
            continue
        require(pad in code, "landing pad alignment")
        covered = [pc for pc in calls if begin <= pc < begin + length]
        require(covered and all(a not in landing for a in covered), "invalid protected call")
        for pc in covered:
            landing[pc] = (pad, action)
    events = {}
    for pc, i in code.items():
        after = pc + i.size
        if pc in calls:
            label = calls[pc]
            link = {} if label in ("unwind", "panic") else {"next": after}
            if pc in landing:
                pad, action = landing[pc]
                link[f"unwind{action}"] = pad
            events[pc] = (label, link)
        elif i.mnemonic in ("ret", "ud2"):
            events[pc] = (i.mnemonic, {})
        elif i.mnemonic.startswith("j") and i.mnemonic != "jmp":
            target = i.operands[0].imm - START
            cond = i.mnemonic
            if cond in INVERSE:
                cond = INVERSE[cond]
                target, after = after, target
            events[pc] = (cond, {"true": target, "false": after})

    def advance(pc):
        seen = set()
        while pc not in events:
            require(pc in code and pc not in seen, f"unresolved route at {pc:#x}")
            seen.add(pc)
            i = code[pc]
            pc = i.operands[0].imm - START if i.mnemonic == "jmp" else pc + i.size
        return pc

    queue, result, indexes = deque(), [], {}

    def intern(pc):
        pos = advance(pc)
        if pos not in indexes:
            indexes[pos] = len(indexes)
            queue.append(pos)
        return indexes[pos]

    intern(0)
    while queue:
        pos = queue.popleft()
        label, edges = events[pos]
        children = {key: intern(value) for key, value in edges.items()}
        result.append(dict(offset=pos, label=label, edges=children))
    require(len(result) == len(events), "unreachable branch/call/exit")
    return result


def event_order(g):
    return [(node["label"], node["edges"]) for node in g]


def direct_refs(image):
    """Corroborate the inventory with .text call/jump rel32 and addend scans."""
    import bisect
    origin, data = section(image, ".text")
    starts = sorted(image.fdes)
    edges, ambiguous = [], []
    for match in re.finditer(b"[\xe8\xe9]", data):
        pos = match.start()
        if pos + 5 > len(data):
            continue
        pc = origin + pos
        if pc + 5 + struct.unpack_from("<i", data, pos + 1)[0] != START:
            continue
        base = starts[bisect.bisect_right(starts, pc) - 1]
        if image.fdes[base]["end"] <= pc:
            ambiguous.append(hex(pc))
            continue
        code = decode(image.body(base, image.fdes[base]["end"] - base), base)
        for i in code:
            if i.address == pc:
                require(i.mnemonic in ("call", "jmp") and i.operands[0].imm == START,
                        "rel32 edge")
                edges.append((hex(base), hex(pc), mnemonic(i)))
    slots = [hex(k) for k, v in image.slots.items() if v == hex(START)]
    require(edges == [("0x5b57860", "0x5b579af", "call 0x5828a30")], "direct callers")
    return dict(edges=edges, outside_fde=ambiguous, dynamic_slots=slots)


def predicate_rows(body, graph):
    code = list(decode(body, START))
    rows = {}
    jumps = {op.operands[0].imm for op in code if op.mnemonic.startswith("j")}
    for node, event in enumerate(graph):
        if not event["label"].startswith("j"):
            continue
        k = next(i for i, op in enumerate(code) if op.address == START + event["offset"])
        pred = next(op for op in reversed(code[:k])
                    if capstone.x86.X86_REG_EFLAGS in op.regs_access()[1])
        require(pred.mnemonic in ("cmp", "test", "bt"), "unrecognized predicate")
        require(all(op.address not in jumps and op.mnemonic != "call"
                    and not op.mnemonic.startswith("j") for op in code[:k]
                    if op.address > pred.address) and code[k].address not in jumps,
                "predicate spans a control transfer")
        rows[node] = dict(offset=pred.address - START, instruction=mnemonic(pred),
                          raw=pred.bytes.hex(), branch=code[k].mnemonic)
    return rows


def witnesses(native, placed):
    # These literal instructions account for the observable table, tracker,
    # writer and serializer decisions. No wildcard register or value masks.
    rules = {
        "sub rsp, 0xb8": 1, "mov rbx, qword ptr [rsi + 0x220]": 1,
        "mov edi, 1": 1, "lea r14, [r15 + 0x20]": 1,
        "cmp dword ptr [r15], 1": 1, "mov rcx, qword ptr [r15 + 8]": 1,
        "mov rdx, qword ptr [r15 + 0x10]": 1, "cmp word ptr [rcx + 0x16a], 0": 2,
        "mov rcx, qword ptr [rcx + 0x170]": 1, "mov edi, 0x10": 1,
        "mov qword ptr [rax], rbx": 1, "mov qword ptr [rax + 8], r12": 1,
        "cmp dword ptr [rbp], 2": 1, "mov r12, qword ptr [rbp + 0x10]": 1,
        "cmp rbx, r12": 1, "mov rdx, rbx": 1, "lea rbx, [r15 + 0x48]": 1,
        "cmp rax, r12": 1, "seta r12b": 1, "cmp qword ptr [rbx], 0": 1,
        "movzx eax, byte ptr [r15 + 0x40]": 2, "cmp eax, 0x17": 1,
        "mov ecx, 0x1c800000": 1, "mov dword ptr [rsp + 0x88], 0x400": 1,
        "mov dword ptr [rsp + 0x88], 0x1000400": 1,
        "movabs rbx, 0x8000000000000004": 1,
        "mov ecx, 0x1fffe5": 1, "mov ecx, 0x1fe00000": 1, "bt ecx, eax": 3,
        "mov qword ptr [rbp + 0x10], rax": 2, "add rbx, qword ptr [rbp + 0x18]": 1,
        "cmovae rax, rbx": 2, "mov qword ptr [rbp + 0x18], rax": 1,
        "mov qword ptr [rbp + 0x18], rbx": 1, "mov rsi, qword ptr [r15 + 0x38]": 1,
        "add rsi, 0x10": 1,
    }
    result = {}
    for which, body in [("native", native), ("compiled", placed)]:
        seen = {}
        for i in decode(body, START):
            term = mnemonic(i)
            if term in rules:
                seen.setdefault(term, []).append(i.address - START)
        for term, n in rules.items():
            require(len(seen.get(term, [])) == n, f"{which} witness {term}")
            result.setdefault(term, {})[which] = seen[term]
    return result


def instructions(label, body, calls):
    lines = []
    for i in decode(body, START):
        off = i.address - START
        lines.append(f"{label}\t{off:#x}\t{i.address:#x}\t{i.bytes.hex()}\t"
                     f"{mnemonic(i)}\t{calls.get(off, '-')}\n")
    return "".join(lines)


def matches(body, fields, native):
    ignored = {j for r in fields for j in range(r["offset"], r["offset"] + r["width"])}
    same = [i for i, (x, y) in enumerate(zip(body, native)) if x == y]
    other = set(same) - ignored
    m = max(len(body), len(native))
    return dict(raw_equal=len(same), raw_total=m, field_bytes=len(ignored),
                outside_equal=len(other), outside_total=m - len(ignored),
                missing=max(0, len(native) - len(body)), extra=max(0, len(body) - len(native)),
                varying_offsets=[i for i, (x, y) in enumerate(zip(body, native)) if x != y])


def serial(record):
    return json.loads(json.dumps(record, default=lambda x: x.hex()))


def frame_from(record):
    f = dict(record)
    for k in ["cie", "cfa", "lsda"]:
        if isinstance(f[k], str):
            f[k] = bytes.fromhex(f[k])
    if f["types"] is not None:
        f["types"] = tuple(f["types"])
        f["filters"] = {int(k): tuple(v) for k, v in f["filters"].items()}
        f["sites"] = [tuple(row) for row in f["sites"]]
    return f


# Direct and GOT references for the *existing* helper windows. Kept apart
# from store. Two PC32 operands of DBCommon::write remain data hypotheses.
HELPERS = {
    "10row_prefix": (4, 0x57C4620),
    "6concat": (4, 0x5B3DF10),
    "Vec$LT$u8$GT$$u3b$$u20$2$u5d$": (4, 0x57D8780),
    "_Unwind_Resume": (4, 0x63F0A50),
    "raw_vec12handle_error": (9, 0x64DF498),
    "_rjem_malloc": (9, 0x64DF480),
    "_rjem_sdallocx": (9, 0x64DF4A0),
    "memcpy": (9, 0x64DF508),
    "rocksdb_writeoptions_create": (9, 0x64E6F70),
    "rocksdb_write": (9, 0x64E6F78),
    "strlen": (9, 0x64DF698),
    "15from_utf8_lossy": (9, 0x64DF640),
    "free": (9, 0x64E20D8),
    "rocksdb_writebatch_destroy": (9, 0x64E6F80),
    "rocksdb_writeoptions_destroy": (9, 0x64E6F88),
    "11begin_panic": (9, 0x64E0D10),
}
IMPORTS = {"memcpy": 0x64DF508, "strlen": 0x64DF698, "free": 0x64E20D8}


def helper_placement(image, base, blob, fields):
    # Alias-safe resolution. Unmangled C names must match the whole symbol.
    bound, placed = [], bytearray(blob)
    for r in fields:
        off, symbol, kind = r["offset"], r["symbol"], r["kind"]
        require(r["width"] == 4 and r["addend"] == -4 and not any(blob[off:off + 4]),
                "helper RELA")
        if kind == 2:
            require(base == 0x58287C0 and symbol.startswith("anon."), "unexpected helper data")
            address = {290: 0x94440F, 297: 0x64C0F18}[off]
            label = "options failure text" if off == 290 else "options failure Location"
        else:
            label = only((key for key in HELPERS
                          if (key in symbol if symbol.startswith("_") else key == symbol)),
                         f"helper symbol {symbol}")
            expected, address = HELPERS[label]
            require(kind == expected, "helper call kind")
            if label in IMPORTS:
                require(address == IMPORTS[label], "import mapping")
            elif kind == 9:
                require(int(image.slots[address], 16) in image.fdes, "helper GOT target")
            elif label != "_Unwind_Resume":
                require(address in image.fdes, "helper function")
        struct.pack_into("<i", placed, off, address + r["addend"] - (base + off))
        bound.append(dict(offset=off, destination=hex(address), label=label))
    return bytes(placed), bound


def support_data(image):
    symbols = [s[0] for s in image._symtab(".dynsym", ".dynstr")]
    seen = {symbols[info >> 32]: at for at, info, add in
            struct.iter_unpack("<QQq", section(image, ".rela.dyn")[1])
            if info & 0xffffffff == 6 and not add and at in IMPORTS.values()}
    require(seen == IMPORTS, "GLOB_DAT")
    for addr, expected in [(0x94440F, "Could not create RocksDB write options"),
                           (0x43F772, "/home/ubuntu/hl/code_Mainnet/z_vendor/rocksdb/src/db_options.rs")]:
        off = image._offset(".rodata", addr)
        require(image.data[off:off + len(expected)] == expected.encode(), "write data")
    loc = image._offset(".data.rel.ro", 0x64C0F18)
    require(image.slots[0x64C0F18] == "0x43f772" and
            struct.unpack_from("<QQII", image.data, loc) == (0, 63, 3195, 9), "write Location")


def compiler_data(folder, symbols):
    # Load the *definitions* of both external PC32 objects from this archive.
    # Rust keeps their names in the referring CGU and their bytes in rocksdb.
    definitions = {}
    for path in sorted((folder / "data").glob("*.o")):
        obj = unwind.Object(path.read_bytes())
        for name, _, sec, value, size in obj.syms:
            symbol = obj.text(name)
            if not sec or symbol not in symbols:
                continue
            require(symbol not in definitions and value == 0, "data definition")
            definitions[symbol] = (obj, sec, size)
    require(set(definitions) == set(symbols), "PC32 definitions")
    text, location = [definitions[sym] for sym in symbols]
    data, sec, n = text
    message = data.section(sec)[:n]
    data, sec, n = location
    loc = data.section(sec)[:n]
    at, (kind, sym, addend) = only(data.relocations(sec).items(), "location file")
    require((at, kind, addend) == (0, 1, 0), "location file ABS64")
    _, _, target, start, size = data.syms[sym]
    file = data.section(target)[start:start + size]
    require(file.endswith(b"\0"), "unterminated path")
    return dict(message=message.decode(), location=loc.hex(), path=file[:-1].decode(),
                file_ref=dict(kind=kind, offset=at, addend=addend, symbol=data.symbol(sym)))


def check_data(obj):
    require(obj["message"] == "Could not create RocksDB write options", "write message")
    require(obj["path"] == "/checkout/src/node115-db/vendor/rocksdb-0.21.0/src/db_options.rs",
            "write path")
    require(struct.unpack("<QQII", bytes.fromhex(obj["location"])) ==
            (0, len(obj["path"].encode()), 3195, 9), "write file location")
    ref = obj["file_ref"]
    require((ref["kind"], ref["offset"], ref["addend"]) == (1, 0, 0), "write ABS64")


def remaining_helpers(image, funcs, subject, prior):
    # Report the actual out-of-line bodies in the same build even where we
    # only model the interface. No new registration follows from this list.
    records = []
    for label in ["entry", "writer", "encode", "io", "release"]:
        fragment, _, _, target = DEST[label]
        symbol, = {r["symbol"] for r in subject["relocations"] if fragment in r["symbol"]}
        native = image.body(target, image.fdes[target]["end"] - target)
        if funcs is not None:
            fn = only((f for f in funcs if symbol in f[2]), label)
            rec, blob = project(fn)
            rec["hex"] = blob.hex()
        else:
            rec = prior["residuals"][len(records)]["object"]
            blob = bytes.fromhex(rec["hex"])
        require(symbol in rec["symbols"] and digest(blob) == rec["body_sha256"]
                and len(blob) == rec["size"], "residual helper")
        records.append(dict(label=label, target=hex(target), target_size=len(native), object=rec,
                            raw_equal=sum(x == y for x, y in zip(blob, native))))
    return records


def support(image, funcs, prior, folder):
    support_data(image)
    # Existing packets already account for these helpers. Only verify the
    # local compiler instance and its relation to the caller.
    rows = []
    for text, address in [("10row_prefix", 0x57C4620), ("7row_key", 0x57C48F0),
                          ("5write17", 0x58287C0)]:
        if funcs is not None:
            fn = only((entry for entry in funcs if any(text in s for s in entry[2])), text)
            rec, blob = project(fn)
            rec["hex"] = blob.hex()
        else:
            rec = prior["helpers"][len(rows)]["object"]
            blob = bytes.fromhex(rec["hex"])
            require(any(text in s for s in rec["symbols"]), "helper identity")
        native = image.body(address, image.fdes[address]["end"] - address)
        require(digest(blob) == rec["body_sha256"] and len(blob) == rec["size"], "helper body")
        if address == 0x58287C0:
            if funcs is not None:
                names = [r["symbol"] for r in rec["relocations"] if r["kind"] == 2]
                require(len(names) == 2, "two PC32 references")
                rec["pc32"] = compiler_data(folder, names)
            check_data(rec["pc32"])
        m = matches(blob, rec["relocations"], native)
        same = m["outside_total"] == m["outside_equal"] and len(blob) == len(native)
        cause = unwind.cause(frame_from(rec["unwind"]), image.frame(address))
        placed, bindings = helper_placement(image, address, blob, rec["relocations"])
        require(same and cause == "equal" and placed == native, "helper comparison")
        rows.append(dict(start=hex(address), target_sha256=digest(native),
                         object=rec, comparison=m, outside_fields=same, unwind=cause,
                         bindings=bindings, placed_sha256=digest(placed)))
    return rows


def compare(image, native, rec, source):
    frame = frame_from(rec["unwind"])
    require(digest(source) == rec["body_sha256"] and len(source) == rec["size"]
            and len(source) == frame["range"], "store extent or identity")
    # Predict from two sibling writes, the forwarder and disjoint children
    # before comparing anything to native store content.
    entry, edges, proof = predict.bind(predict.collect(image, START, END))
    require(entry == (4, START), "forwarder placement")
    where = predict.adjacent(image, entry[1], edges["write"][1])
    pieces = predict.render(where, entry[1], frame)
    placed, calls = place(source, rec["relocations"], edges)
    require(edges == {k: v[1:3] for k, v in DEST.items()}, "predicted call targets")
    predict.validate_body(placed, native)
    metadata = predict.validate_records(image, pieces)
    raw_calls = native_calls(native)
    require(native_calls(placed) == calls, "placed call validation")
    require(Counter(calls.values()) == Counter(raw_calls.values()), "edge multiplicities")
    native_frame = image.frame(START)
    require(not unwind.differences(frame, native_frame), "compiler unwind comparison")
    require(native_frame["fde"] == where["fde"] and native_frame["cie_va"] == where["cie"]
            and native_frame["lsda_va"] == where["lsda"], "frame record positions")
    nflow = flow(native, raw_calls, native_frame)
    cflow = flow(placed, calls, frame)
    require(event_order(nflow) == event_order(cflow), "branch, call, exit or exception routing")
    np = predicate_rows(native, nflow)
    cp = predicate_rows(placed, cflow)
    predicates = []
    call_sites = []
    for k, (a, b) in enumerate(zip(nflow, cflow)):
        if k in np:
            predicates.append(dict(node=k, native=np[k], compiled=cp[k],
                                   same=np[k]["raw"] == cp[k]["raw"]))
        if a["label"] in DEST:
            call_sites.append(dict(node=k, label=a["label"],
                                   native=hex(START + a["offset"]), compiled=hex(START + b["offset"])))
    m = matches(source, rec["relocations"], native)
    require(m["outside_equal"] == m["outside_total"] == 1239
            and m["field_bytes"] == 116 and m["raw_equal"] == 1261, "raw comparison")
    require(len(predicates) == 33 and all(p["same"] for p in predicates), "predicates")
    require(Counter(r["kind"] for r in rec["relocations"]) == {4: 11, 9: 18},
            "field kinds")
    require(len(decode(placed, START)) == 318, "instruction count")
    m["placed_equal"] = sum(a == b for a, b in zip(placed, native))
    m["placed_sha256"] = digest(placed)
    m["exact_after_placement"] = placed == native
    uf = dict(native=native_frame, differences=unwind.differences(frame, native_frame),
              cause=unwind.cause(frame, native_frame),
              cfa_differences=[k for k, (x, y) in enumerate(zip(frame["cfa"], native_frame["cfa"]))
                               if x != y])
    doc = dict(target=SHA, start=hex(START), end=hex(END), target_body_sha256=digest(native),
               subject=rec, comparison=m, unwind=uf, call_sites=call_sites,
               prediction=dict(entry=hex(entry[1]), roles=proof,
                               frame_placement=where, records=metadata),
               flow=dict(native=nflow, compiled=cflow, predicates=predicates))
    disasm = "side\toffset\tva\traw\tinstruction\tcall\n"
    disasm += instructions("node", native, raw_calls)
    disasm += instructions("placed", placed, calls)
    return doc, placed, disasm


def summary(doc):
    m = doc["comparison"]
    g = doc["flow"]["native"]
    pred = doc["flow"]["predicates"]
    print("RE-009 #3910 Linux x86-64 node #115", SHA)
    print(f"{START:#x}..{END:#x} {END - START} bytes, FDE {doc['unwind']['native']['fde']:#x}")
    print("Caller probes", len(doc["ownership"]), "direct references", doc["refs"]["edges"])
    print("Compiler bytes", doc["subject"]["size"], "target bytes", END - START)
    print(f"Raw {m['raw_equal']}/{m['raw_total']}, outside compiler fields "
          f"{m['outside_equal']}/{m['outside_total']}, placed {m['placed_equal']}/{m['raw_total']}")
    kinds = Counter(r["kind"] for r in doc["subject"]["relocations"])
    print("Disjoint predictions", len(doc["prediction"]["roles"]), "roles")
    print("Linked unwind", {k: v["bytes"] for k, v in doc["prediction"]["records"].items()})
    print("Field counts", dict(sorted(kinds.items())), "resolved roles", len(DEST))
    print("Matching events", len(g), "edges", sum(len(x["edges"]) for x in g),
          "branch predicates with identical flag producer",
          f"{sum(p['same'] for p in pred)}/{len(pred)}")
    print("Selected instruction witnesses", sum(len(w["native"]) for w in doc["witnesses"].values()))
    print("Matching middle def-use routes", doc["slices"]["routes"], doc["slices"]["exits"])
    print("Frame differences", doc["unwind"]["differences"], "CFA offsets",
          doc["unwind"]["cfa_differences"])
    for h in doc["helpers"]:
        x = h["comparison"]
        print(f"Helper {h['start']} {x['raw_equal']}/{x['raw_total']} raw, "
              f"{x['outside_equal']}/{x['outside_total']} outside fields, unwind {h['unwind']}")
    for res in doc["residuals"]:
        print(f'Boundary {res["label"]} {res["target"]} emits {res["object"]["size"]} B, '
              f'node {res["target_size"]} B')
    print("Whole placed body equal", m["exact_after_placement"])


def cargo_names(expected, observed):
    """A Cargo checkout move changes local rocksdb hashes, including promotions."""
    pairs, inverse = {}, {}

    def token(s):
        if re.fullmatch(r"anon\.[0-9a-f]{32}\.(?:1|8|14|15)\.llvm\.\d+", s):
            return "anon." + s.split(".")[2]
        if s.startswith(("_ZN", ".text._ZN")) and "rocksdb" in s:
            return re.sub(r"17h[0-9a-f]{16}E(?:\.llvm\.\d+)?$", "17hE", s)
        return s

    def visit(a, b, key):
        require(type(a) is type(b), "changed metadata type")
        if isinstance(a, dict):
            require(a.keys() == b.keys(), "metadata keys")
            for field in a:
                visit(a[field], b[field], field)
        elif isinstance(a, list):
            require(len(a) == len(b), "metadata list length")
            for x, y in zip(a, b):
                visit(x, y, key)
        elif a != b or key in ("symbol", "symbols", "section"):
            require(key in ("symbol", "symbols", "section") and isinstance(a, str)
                    and token(a) == token(b), f"metadata {key}")
            # Repeated references must be renamed identically. Require a
            # bijection, including the function's .text section symbol.
            a, b = a.removeprefix(".text."), b.removeprefix(".text.")
            require(pairs.setdefault(a, b) == b and inverse.setdefault(b, a) == a,
                    "inconsistent or merged symbol names")

    visit(expected, observed, "")
    return {a: b for a, b in pairs.items() if a != b}


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("objects", type=Path, nargs="?")
    parser.add_argument("--emit", type=Path, help="new directory for measured evidence")
    args = parser.parse_args()
    image = unwind.load_target()
    require(unwind.SHA256 == SHA and image.fdes[START]["end"] == END, "wrong input")
    native = image.body(START, END - START)
    funcs, prior = None, None
    if args.objects:
        funcs = extract(args.objects)
        entry = only((x for x in funcs if "store" in x[2]), "store symbol")
        rec, source = project(entry)
    else:
        require(args.emit is None, "--emit needs actual compiler objects")
        prior = json.loads((HERE / "records.json").read_bytes())
        rec = prior["subject"]
        source = (HERE / "unplaced.bin").read_bytes()
    doc, placed, disasm = compare(image, native, rec, source)
    require(doc["comparison"]["exact_after_placement"], "comparison must cover the whole store")
    doc.update(ownership=owner(image), refs=direct_refs(image), destinations=destinations(image),
               slices=compare_slices(decode(native, START), decode(placed, START),
                                     native_calls(native), native_calls(placed), INVERSE),
               allocation_edges=allocation_edges(image),
               witnesses=witnesses(native, placed),
               helpers=support(image, funcs, prior, args.objects),
               residuals=remaining_helpers(image, funcs, rec, prior))
    summary(doc)
    files = {"unplaced.bin": source, "placed.bin": placed,
             "disassembly.tsv": disasm.encode(),
             "records.json": (json.dumps(serial(doc), indent=2, sort_keys=True) + "\n").encode()}
    if args.emit is not None:
        args.emit.mkdir()
        for name, data in files.items():
            (args.emit / name).write_bytes(data)
    else:
        for name, data in files.items():
            expected = (HERE / name).read_bytes()
            if name == "records.json" and args.objects and expected != data:
                changes = cargo_names(json.loads(expected), json.loads(data))
                require(bool(changes), "unexplained metadata change")
                print("Checkout-dependent compiler symbol spellings", len(changes))
                for original, updated in changes.items():
                    print(original, "->", updated)
            else:
                require(expected == data, f"mismatch in {name}")
        print("Stored body, placed body, disassembly and comparison agree")


if __name__ == "__main__":
    main()
