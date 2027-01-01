"""Static Node #115 upper serialization inventory and independent selector rebuild."""
import argparse
import collections
import csv
import hashlib
import json
import runpy
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import capstone as cs
from capstone import x86_const as x86

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WI = ROOT / "research/work-items"
FORK = ROOT / "src/bincode-fork/src"
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import load_registry

UW = runpy.run_path(str(WI / "RE-005-node115-serialization-unwind-wave1/verify.py"))
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
FIRST = 0x4000000
FRAME, WORD = 0x58235D0, 0x5821F30
COMPILER = "rustc 1.95.0 (59807616e 2026-04-14)"
ROLES = {
    0x4EFF5F0: "caller: ClientBlockWireOrTx",
    0x59D5EA0: "caller: block header with BlockParent",
    0x5823210: "two-pass vector, 376-byte caller elements",
    FRAME: "two-pass selector frame",
}
UNWIND = ["bincode-fork-unwind-records", "bincode-fork-container-unwind-records",
          "serialization-unwind-wave1", "serialization-unwind-wave2", "serialization-unwind-wave3"]


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def read(t, section, address, size):
    s = t.secs[section]
    pos = address - s["address"]
    require(0 <= pos <= s["size"] - size, f"{address:#x} outside {section}")
    pos += s["offset"]
    return t.data[pos:pos + size]


def dynamic(t):
    """Resolve RELATIVE slots and retain the actual name of dynamic imports."""
    symbols = t.secs[".dynsym"]["offset"]
    strings = t.secs[".dynstr"]["offset"]
    result = {}
    for name in (".rela.dyn", ".rela.plt"):
        s = t.secs[name]
        for offset in range(s["offset"], s["offset"] + s["size"], 24):
            slot, info, add = struct.unpack_from("<QQq", t.data, offset)
            sym, kind = divmod(info, 1 << 32)
            if kind == 8:
                result[slot] = hex(add)
            elif sym:
                start = strings + struct.unpack_from("<I", t.data, symbols + 24 * sym)[0]
                result[slot] = t.data[start:t.data.index(0, start)].decode()
    return result


def references(t, md, slots, start, end):
    """Decode whole instructions. Keep unresolved indirect control flow explicit."""
    result = []
    pos = start
    for ins in md.disasm(t.body(start, end - start), start):
        pos += ins.size
        op = ins.operands
        branch = ins.group(cs.CS_GRP_CALL) or ins.group(cs.CS_GRP_JUMP)
        rip = [o for o in op if o.type == x86.X86_OP_MEM and o.mem.base == x86.X86_REG_RIP]
        if rip:
            address = pos + rip[0].mem.disp
            role = ins.mnemonic if branch else "data"
            row = [ins.address - start, role, hex(address)]
            if address in slots:
                row.append(slots[address])
            result.append(row)
        elif branch and op[0].type == x86.X86_OP_IMM:
            if not start <= op[0].imm < end:
                result.append([ins.address - start, ins.mnemonic, hex(op[0].imm)])
        elif branch:
            result.append([ins.address - start, "indirect", ins.op_str])
    require(pos == end, f"incomplete decode at {pos:#x}")
    return result


def unwind_sources():
    rows = {}
    for suffix in UNWIND:
        path = WI / ("RE-005-node115-" + suffix) / "records.json"
        rec = json.loads(path.read_text())
        for r in rec.get("rows", rec["windows"]):
            a = int(r["start"], 16)
            if a >= FIRST:
                require(a not in rows, f"duplicate unwind {a:#x}")
                rows[a] = (suffix, r)
    return rows


def check_unwind(t, a, compiled):
    tr = UW["target_record"](t, a)
    require(t.table[a] == t.fdes[a]["fde"], "wrong unwind lookup")
    if compiled:
        require(compiled["fde_range"] == tr["range"], "wrong FDE extent")
        cie = bytes.fromhex(compiled["cie"])
        if tr["aug"] == "zPLR":
            require(tr["personality_slot"] == 0x64EFA28, "personality")
            require(cie[19:23] == bytes(4), "placed personality")
            require(cie[:19] == tr["cie"][:19] and cie[23:] == tr["cie"][23:], f"CIE {a:#x}")
        else:
            require(cie == tr["cie"], f"CIE {a:#x}")
        program = bytes.fromhex(compiled["program"])
        if "group" in compiled:
            require(program[:1] == b"\0", "augmentation length")
            program = program[1:]
        if compiled.get("last_in_object") and program == tr["program"] + bytes(4):
            program = program[:-4]
        require(program == tr["program"], f"CFI {a:#x}")
        if tr["lsda"] is not None:
            data = bytes.fromhex(compiled["lsda"])
            parsed = UW["parse_lsda"](data, 0)
            fde = t.fdes[a]
            addr = fde["fde"] + 17 + struct.unpack_from("<i", fde["program"], 1)[0]
            require(parsed == tr["lsda"] and data == read(t, ".gcc_except_table", addr, len(data)),
                    f"LSDA {a:#x}")
        else:
            require(compiled.get("lsda") is None, "unexpected LSDA")
    return [hex(t.fdes[a]["fde"]), tr["aug"], digest(tr["program"]),
            digest(tr["lsda"]) if tr["lsda"] else None]


def inventory(t, slots):
    table = WI / "RE-005-node115-serialization-mapped-inventory/inventory.tsv"
    partition = WI / "RE-005-node115-bincode-fork-cross-cgu-identity/records.json"
    parts = json.loads(partition.read_text())["cross_cgu_location_100_partition"]["fdes"]
    by_va = {int(r["start"], 16): r for r in parts if int(r["start"], 16) >= FIRST}
    with table.open() as f:
        rows = [r for r in csv.DictReader(f, delimiter="\t") if int(r["start_va"], 16) >= FIRST]
    unwind = unwind_sources()
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    refs = collections.defaultdict(list)
    for slot, dest in slots.items():
        if dest.startswith("0x"):
            refs[dest].append(hex(slot))
    out = {}
    for r in rows:
        a, b = int(r["start_va"], 16), int(r["end_va"], 16)
        require(a + t.fdes[a]["range"] == b and hex(a) not in out, "inventory extent")
        part = by_va.get(a)
        require(bool(part) == bool(int(r["in_partition"])), "partition membership")
        if part:
            require(int(part["end"], 16) == b, "partition extent")
        name, compiled = unwind.get(a, (None, None))
        out[hex(a)] = dict(end=hex(b), mapped_scope=r["scope"],
                           location_role=part["category"] if part else None,
                           inferred=ROLES.get(a), unwind_source=name,
                           unwind=check_unwind(t, a, compiled),
                           pointers=refs[hex(a)], references=references(t, md, slots, a, b))
    require(len(out) == 153 and all(hex(a) in out for a in by_va), "upper inventory")
    return out


def compile_probe():
    require(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip() == COMPILER,
            "wrong compiler")
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        shutil.copytree(HERE / "harness", base / "probe")
        for f in ("selector.rs", "error.rs"):
            shutil.copyfile(FORK / f, base / "probe/src" / f)
        subprocess.run(["cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked",
                        "--target-dir", str(base / "target"), "-j4", "--bin", "probe",
                        "--", "-Csave-temps"], cwd=base / "probe", check=True)
        return extract(base / "target/release/deps")


def extract(deps):
    functions = {}
    for path in deps.glob("probe-*.probe.*rcgu.o"):
        data = path.read_bytes()
        if data[:4] != b"\x7fELF":
            continue
        obj = UW["Object"](data)
        for name, kind, idx, value, size in obj.syms:
            if kind != 2 or not idx or "probe" not in name:
                continue
            if "encode_to_vec_ref" in name:
                role = "selector"
            elif "u32$u20$as$u20$probe..Encode" in name:
                role = "word"
            else:
                continue
            body = obj.section(idx)
            require(role not in functions and value == 0 and size == len(body), "whole function")
            fields = []
            for off, typ, add, sym in obj.rel[idx]:
                symbol, stype, sec, val, length = obj.syms[sym]
                if stype == 3:
                    symbol = obj.section_name(sec)
                require(add == -4 and body[off:off+4] == bytes(4), "nonempty object field")
                if typ == 2:
                    require(obj.section_name(sec).startswith(".rodata") and length == 4, "literal")
                    symbol = "u32=" + str(struct.unpack_from("<I", obj.section(sec), val)[0])
                fields.append([off, typ, symbol])
            functions[role] = dict(body=body.hex(), fields=fields,
                                   unwind=UW["extract_frame"](obj, idx))
    require(set(functions) == {"selector", "word"}, "probe functions missing")
    return functions


# Each entry specifies an observed destination and its independently compiled role.
# No target address is given to rustc, a linker or a placement routine.
RESERVE = ".text.unlikely._ZN5alloc7raw_vec20RawVecInner$LT$A$GT$7reserve21do_reserve_and_handle"
WORD_SYMBOL = ".text._ZN37_$LT$u32$u20$as$u20$probe..Encode$GT$6encode"
BINDINGS = {
    WORD: [(4, RESERVE, 0x5963A10, None)] * 5,
    FRAME: [
        (9, "_rjem_malloc", 0x64DF480, "0x6355830"),
        (2, "u32=1", 0x45A05C, None),
        (4, WORD_SYMBOL, WORD, None),
        (2, "u32=0", 0x459E6C, None),
        (4, WORD_SYMBOL, WORD, None),
        (9, "_rjem_sdallocx", 0x64DF4A0, "0x635de30"),
        (4, RESERVE, 0x5963A10, None),
        (9, "_RNvNtCslNYArtu3iFV_5alloc7raw_vec12handle_error", 0x64DF498, "0x141e264"),
        (9, "_rjem_sdallocx", 0x64DF4A0, "0x635de30"),
        (4, "_Unwind_Resume", 0x63F0A50, None),
    ],
}


def compare(t, slots, a, probe):
    obj = bytes.fromhex(probe["body"])
    require(len(obj) == t.fdes[a]["range"], "compiler extent")
    check_unwind(t, a, probe["unwind"])
    target = t.body(a, len(obj))
    fields = probe["fields"]
    require(len(fields) == len(BINDINGS[a]), "relocation count")
    mask = set()
    links = []
    for (off, kind, symbol), (typ, name, addr, dest) in zip(fields, BINDINGS[a]):
        require(kind == typ and (symbol.startswith(name + "17h") if name.startswith(".text")
                                 else symbol == name), "wrong symbol")
        opcode = {2: b"\x48\x8d\x35", 4: b"\xe8", 9: b"\xff\x15"}[kind]
        require(obj[off-len(opcode):off] == target[off-len(opcode):off] == opcode,
                "wrong instruction")
        require(obj[off:off+4] == bytes(4), "placed field")
        actual = a + off + 4 + struct.unpack_from("<i", target, off)[0]
        require(actual == addr, "destination")
        if kind == 2:
            literal, = struct.unpack("<I", read(t, ".rodata", addr, 4))
            require(symbol == f"u32={literal}", "literal mismatch")
        elif kind == 9:
            require(slots[addr] == dest, "wrong GOT addend")
        elif name == "_Unwind_Resume":
            stub = read(t, ".plt", addr, 6)
            require(stub[:2] == b"\xff\x25" and
                    slots[addr + 6 + struct.unpack_from("<i", stub, 2)[0]] == name, "PLT")
        else:
            require(addr in t.fdes, "callee entry")
        links.append([off, hex(addr), dest])
        mask.update(range(off, off+4))
    diffs = [i for i, pair in enumerate(zip(obj, target)) if pair[0] != pair[1]]
    residual = sorted(set(diffs) - mask)
    require(a != WORD or not residual, "word instruction drift")
    return dict(start=hex(a), extent=len(obj), raw_equal_bytes=len(obj)-len(diffs),
                target_sha256=digest(target), object_sha256=digest(obj),
                bindings=links, raw_differences=diffs, non_relocation_differences=residual)


def registry(t, rows):
    result = {}
    for w in load_registry(ROOT)["windows"]:
        key = hex(w["start"])
        if w["target"] != "node115" or key not in rows:
            continue
        require(key not in result and rows[key]["end"] == hex(w["end"]), "ownership extent")
        require(digest(t.body(w["start"], w["end"]-w["start"])) == w["target_body_sha256"],
                "registry digest")
        source = w["source"]["path"]
        if "masked twin" in w["label"]:
            status = "twin"
        elif "reloc-placements" in source or "relocations-raw-equal" in source:
            status = "placement packet"
        else:
            status = "other"
        result[key] = [w["component"], w["id"], status]
    return result


def caller_context(t, slots):
    """Distinguish two same-sized caller wrappers by decoded edges, without credit."""
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    wrappers = {}
    for a, first_call, encode in [(0x4E454E0, 0x5AA3520, FRAME),
                                   (0x4E45E70, 0x5A9EB20, 0x5823210)]:
        require(t.fdes[a]["range"] == 534, "caller extent")
        refs = references(t, md, slots, a, a + 534)
        calls = {offset: dst for offset, op, dst, *_ in refs if op == "call"}
        require([calls[i] for i in [49, 147, 309]] == [hex(first_call), hex(encode), hex(encode)],
                "caller identity")
        wrappers[hex(a)] = dict(end=hex(a + 534), references=refs, credit=False)
    locations = {}
    for addr in [0x649DB00, 0x649FC78, 0x64B0F08, 0x64B0FF0]:
        n, line, col = struct.unpack("<QII", read(t, ".data.rel.ro", addr+8, 16))
        name = read(t, ".rodata", int(slots[addr], 16), n).decode()
        locations[hex(addr)] = [name, line, col]
    return dict(wrappers=wrappers, locations=locations)


def generate(t, probe):
    slots = dynamic(t)
    rows = inventory(t, slots)
    for addr, text in ((0x919611, b"ClientBlockWireOrTx"), (0x938666, b"BlockParent")):
        require(read(t, ".rodata", addr, len(text)) == text, "caller type name")
    comparisons = [compare(t, slots, a, probe[k]) for a, k in
                   [(FRAME, "selector"), (WORD, "word")]]
    return dict(target_sha256=SHA, compiler=COMPILER, credit=False, total_function_windows=None,
                sources={p: digest((FORK / p).read_bytes()) for p in ("error.rs", "selector.rs")},
                probe=probe, comparisons=comparisons, inventory=rows, context=caller_context(t, slots))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--rebuild", action="store_true")
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--registry", action="store_true")
    args = parser.parse_args()
    records = HERE / "records.json"
    target = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(len(target) == 105896032 and digest(target) == SHA, "node #115")
    t = UW["Target"](target)
    old = {} if args.write else json.loads(records.read_text())
    probe = compile_probe() if args.write or args.rebuild else old["probe"]
    data = generate(t, probe)
    rows = data["inventory"]
    data["registry_snapshot"] = registry(t, rows) if args.write or args.registry else old["registry_snapshot"]
    if args.write:
        records.write_text(json.dumps(data, indent=1, sort_keys=True) + "\n")
    else:
        require(data == old, "record drift")
    print("node #115", SHA, COMPILER)
    print("upper mapped FDEs", len(rows), "bytes", sum(int(r["end"], 16)-int(k, 16) for k,r in rows.items()))
    print("unwind comparisons", sum(bool(r["unwind_source"]) for r in rows.values()))
    print("registered", sorted(collections.Counter(v[0] for v in data["registry_snapshot"].values()).items()))
    print("unregistered at snapshot", sorted(set(rows) - data["registry_snapshot"].keys()))
    for r in data["comparisons"]:
        print(r["start"], "raw", r["raw_equal_bytes"], "/", r["extent"],
              "bindings", len(r["bindings"]), "non-relocation differences", r["non_relocation_differences"])
    print("No byte or gate credit.")


if __name__ == "__main__":
    main()
