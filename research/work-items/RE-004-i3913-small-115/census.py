"""RE-004 #3913. Rebuild and place the perpetual UserState copied-byte visitor."""
from collections import defaultdict
import json
from pathlib import Path
import re
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WORK = ROOT / "work/fees-perp-byte-state-115"
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress as bp
import unwind_compare_115 as uw

BASE = "235301406f18926c24928a38a6b54c74c360257e"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
VA, N = 0x4816260, 1704
WINDOW_PREFIX = "node115-risk-perp-byte-state-"
FORMAT = b"\x0einvalid type: \xc0\x0b, expected \xc0\0"
LOCATIONS = {
    0x649cef8: (0x4366e1, 1096, 17, b"/home/ubuntu/hl/code_Mainnet/z_vendor/serde_core/src/de/value.rs"),
    0x64a36e8: (0x43a956, 600, 48, b"/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/alloc/src/collections/btree/navigate.rs"),
}
# Address of Expected vtable -> type, fmt method, literal, bytes.
TABLES = {
    0x649b638: ("DailyScaledVlms", 0x4d9c530, 0x79ccc8, b"tuple struct DailyScaledVlms"),
    0x649ad78: ("ScaledAndRawVlm", 0x4d9c980, 0x79ccfc, b"struct ScaledAndRawVlm"),
    0x64a22e0: ("PositionMap", 0x51ad6e0, 0x7c84fd, b"struct PositionMap"),
    0x64a09c0: ("Ntli", 0x50d8f30, 0x91b42b, b"tuple struct Ntli"),
    0x649d5a0: ("Time", 0x4e397b0, 0x7bd294, b"tuple struct Time"),
    0x64a96b8: ("ScaledVlm", 0x56169d0, 0x7d9e73, b"tuple struct ScaledVlm"),
}
LITERALS = {literal: text for _, _, literal, text in TABLES.values()} | {0x44f07a: FORMAT}
GOT = {
    0x64dfed0: 0x5c4f380, 0x64df4a0: 0x635de30, 0x64df520: 0x1681da0,
    0x64df4c0: 0x1680cab, 0x64df6e8: 0x141e3a0, 0x64df480: 0x6355830,
    0x64df498: 0x141e264, 0x64df830: 0x1680c10,
}
# Ordered source roles vs target operands. Require actual ELF fields for all of them.
ERROR = [("Unexpected", 0x64dfed0), ("8Expected", 0x57a6f70), ("literal", 0x44f07a),
         ("9rmp_serde6decode", 0x4892290)]
FREE = ("_rjem_sdallocx", 0x64df4a0)
BTREE = [FREE]*4 + [("location", 0x64a36e8), ("unwrap_failed", 0x64df830)]
BINDINGS = {
    VA: [("11PositionMap", 0x517d160), ("table", 0x649b638), *ERROR,
         ("4Perp", 0x524a4c0), FREE, ("4Ntli", 0x50bef30), ("4Time", 0x4e36a50),
         ("table", 0x649ad78), *ERROR, ("9ScaledVlm", 0x5479ae0),
         ("17AddCrossScaledVlm", 0x5244c40), FREE]
        + [("location", 0x649cef8), ("add_overflow", 0x64df520)]*3
        + [("15DailyScaledVlms", 0x4877a40), ("11PositionMap", 0x4879000),
           ("_Unwind_Resume", 0x63f0a50), ("panic_in_cleanup", 0x64df4c0)],
    0x517d160: [("table", 0x64a22e0), *ERROR],
    0x50bef30: [("table", 0x64a09c0), *ERROR],
    0x4e36a50: [("table", 0x649d5a0), *ERROR],
    0x5479ae0: [("table", 0x64a96b8), *ERROR],
    0x57a6f70: [],
    0x4892290: [("format_inner", 0x64df6e8), ("_rjem_malloc", 0x64df480),
                ("memcpy", 0x64df508), ("handle_error", 0x64df498)],
    0x4877a40: [("Drop4drop", 0x5244c40), FREE],
    0x4879000: [("Drop4drop", 0x524a4c0), FREE],
    0x524a4c0: BTREE, 0x5244c40: BTREE,
    **{method: [("literal", literal)] for _, method, literal, _ in TABLES.values()},
}


def objects(run):
    definitions = defaultdict(list)
    for path in sorted((WORK / ("obj-" + run)).glob("user.user.*.rcgu.o")):
        obj = uw.Object(path.read_bytes())
        for i, (name, kind, sec, off, n) in enumerate(obj.syms):
            if kind in (1, 2) and sec and n and name:
                definitions[obj.text(name)].append((obj, i))
    root, = [entry for name, entries in definitions.items() for entry in entries if all(
        piece in name for piece in ("PerpUserState", "visit_seq", "SeqDeserializer", "Copied",
                                    "4Iterh", "rmp_serde6decode"))]

    def resolve(obj, idx):
        _, kind, sec, off, n = obj.syms[idx]
        if sec and kind != 3:
            return obj, idx
        name = obj.symbol(idx)
        if not sec:
            entry, = definitions[name]
            return entry
        # STT_SECTION references may address a function or unnamed literal directly.
        for owner, index in definitions.get(name, []):
            if owner is obj and obj.syms[index][2:4] == (sec, off):
                return owner, index
        return obj, idx

    return root, resolve


def contents(obj, idx):
    _, kind, sec, off, n = obj.syms[idx]
    assert sec and kind in (1, 2, 3)
    data = obj.section(sec)
    if kind == 3:
        assert off == n == 0
        return data
    assert off+n <= len(data)
    return data[off:off+n]


def fields(obj, idx):
    _, _, sec, off, n = obj.syms[idx]
    assert off == 0 and n == len(obj.section(sec))
    return [dict(offset=at, kind=k, symbol=obj.symbol(index), symbol_index=index, addend=ad)
            for at, (k, index, ad) in sorted(obj.relocations(sec).items())]


def pointer(obj, idx, at):
    _, _, sec, off, _ = obj.syms[idx]
    assert off == 0 and contents(obj, idx) == obj.section(sec)
    (pos, (kind, symbol, add)), = obj.relocations(sec).items()
    assert (pos, kind, add) == (at, 1, 0)
    return symbol


def read(t, va, n):
    sec, = [s for s in t.secs.values() if s["address"] <= va and va+n <= s["address"]+s["size"]]
    at = sec["offset"] + va - sec["address"]
    return t.data[at:at+n]


def dynamic(t):
    dyn = {}
    names = list(t._symtab(".dynsym", ".dynstr"))
    for name in (".rela.dyn", ".rela.plt"):
        sec = t.secs[name]
        for at, info, ad in struct.iter_unpack("<QQq", read(t, sec["address"], sec["size"])):
            assert at not in dyn
            dyn[at] = (info & 0xffffffff, info >> 32, ad)
    for slot, dest in GOT.items():
        assert dyn[slot] == (8, 0, dest)
    for slot, kind, text in [(0x64df508, 6, "memcpy"), (0x64ee178, 7, "_Unwind_Resume")]:
        k, i, ad = dyn[slot]
        assert k == kind and ad == 0 and names[i][0] == text
    plt = read(t, 0x63f0a50, 6)
    assert plt[:2] == b"\xff%" and 0x63f0a56 + struct.unpack_from("<i", plt, 2)[0] == 0x64ee178
    return dyn


def decode(t, va):
    n = t.fdes[va]["end"] - va
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    code = list(cs.disasm(t.body(va, n), va))
    assert sum(i.size for i in code) == n
    return code


def place(va, src, fields):
    linked = bytearray(src)
    for f in fields:
        off = f["offset"]
        assert f["addend"] == -4 and src[off:off+4] == bytes(4)
        struct.pack_into("<i", linked, off, f["symbol_va"] + f["addend"] - va - off)
    return bytes(linked)


def unwind(t, va, obj, idx, dyn):
    _, _, sec, off, n = obj.syms[idx]
    src, dst = obj.frame(sec, off), t.frame(va)
    assert not uw.differences(src, dst) and src["range"] == n
    eh, pos, end, (cie, meta), base = obj._sites[sec, off]
    rels = obj.relocations(eh)
    pc = rels[pos+8]
    assert obj.place(pc) == (sec, off) and pc[2] == 0
    fde = obj.section(eh)[pos:end]
    assert struct.unpack_from("<I", fde, 4)[0] == pos+4-base
    f, c = dst["fde"], dst["cie_va"]
    linked_fde, linked_cie = bytearray(fde), bytearray(cie)
    struct.pack_into("<Ii", linked_fde, 4, f+4-c, va-(f+8))
    table, slot = b"", None
    if src["lsda"]:
        assert meta["augmentation"] == "zPLR"
        _, field = uw.blank_personality(cie, meta["augmentation"])
        k, ix, add = rels[base+field]
        assert (k, add, uw.plain(obj.symbol(ix))) == (2, 0, "rust_eh_personality")
        slot = t.cies[c]["personality_slot"]
        assert dyn[slot] == (8, 0, 0x5cad7b0)
        struct.pack_into("<i", linked_cie, field, slot-(c+field))
        section, offset = obj.place(rels[pos+17])
        assert offset == 0 and not obj.relocations(section)
        assert obj.section_name(section) == ".gcc_except_table." + obj.symbol(idx)
        table = obj.section(section)
        assert table == read(t, dst["lsda_va"], len(table))
        assert table.startswith(src["lsda"]) and not any(table[len(src["lsda"]):])
        struct.pack_into("<i", linked_fde, 17, dst["lsda_va"]-(f+17))
    assert linked_cie == t._record_bytes(c) and linked_fde == t._record_bytes(f)
    return dict(object_cie=cie.hex(), object_fde=fde.hex(), target_cie=linked_cie.hex(),
                target_fde=linked_fde.hex(), personality_slot=slot, lsda=table.hex(),
                parsed_lsda_bytes=len(src["lsda"] or b""), sites=src["sites"],
                filters=src["filters"], cfa=src["cfa"].hex())


def compare(run, t, dyn):
    root, resolve = objects(run)
    todo, records, tables, locations = {VA: root}, {}, {}, {}
    drops = {}
    while todo:
        va, (obj, idx) = todo.popitem()
        symbol = obj.symbol(idx)
        if va in records:
            assert records[va]["symbol"] == symbol
            continue
        if va in (0x517d160, 0x50bef30, 0x4e36a50, 0x5479ae0):
            assert "14U8Deserializer" in symbol and "9rmp_serde6decode5Error" in symbol
        src = contents(obj, idx)
        assert obj.syms[idx][1] == 2 and len(src) == t.fdes[va]["end"] - va
        dst = t.body(va, len(src))
        ends = {i.address + i.size: i for i in decode(t, va)}
        rels = fields(obj, idx)
        for field, (role, d) in zip(rels, BINDINGS[va], strict=True):
            key, kind, index = field["symbol"], field["kind"], field["symbol_index"]
            field.update(label=role, symbol_va=d)
            end = va + field["offset"] + 4
            ins = ends[end]
            if kind == 4:
                assert (ins.mnemonic in ("call", "jmp") and ins.imm_size == 4
                        and ins.operands[0].imm == d and ins.imm_offset + 4 == ins.size)
            else:
                assert kind in (2, 9) and "rip" in ins.op_str and end + ins.disp == d
                assert ins.disp_size == 4 and ins.disp_offset + 4 == ins.size
                if kind == 2:
                    assert ins.mnemonic == "lea"
            if role in ("table", "literal", "location"):
                assert kind == 2
                owner, item = resolve(obj, index)
                raw = contents(owner, item)
                if role == "table":
                    name, method, literal, text = TABLES[d]
                    assert raw == read(t, d, 32) == struct.pack("<4Q", 0, 0, 1, 0)
                    ref = pointer(owner, item, 24)
                    key = owner.symbol(ref)
                    assert name in key and "8Expected3fmt" in key and dyn[d+24] == (8, 0, method)
                    todo[method] = resolve(owner, ref)
                    tables[d] = dict(raw=raw.hex(), method=key, relative=dyn[d+24],
                                     literal=literal, expected=text.decode())
                elif role == "location":
                    path, line, col, text = LOCATIONS[d]
                    assert raw == read(t, d, 24) == struct.pack("<QQII", 0, len(text), line, col)
                    ref = pointer(owner, item, 0)
                    data = contents(*resolve(owner, ref))
                    assert dyn[d] == (8, 0, path)
                    assert data[:len(text)+1] == text+b"\0" == read(t, path, len(text)+1)
                    locations[d] = dict(raw=raw.hex(), path=text.decode(), relative=dyn[d])
                else:
                    expected = LITERALS[d]
                    assert raw == expected == read(t, d, len(expected))
                    field["data_hex"] = raw.hex()
            else:
                assert role in key
                if d in BINDINGS:
                    assert kind == (2 if d == 0x57a6f70 else 4)
                    child = resolve(obj, index)
                    assert child[0].symbol(child[1]) == key
                    if d in todo:
                        assert todo[d] == child
                    todo[d] = child
                elif d == 0x63f0a50:
                    assert kind == 4 and key == "_Unwind_Resume"
                    field.update(slot=0x64ee178, dynamic=dyn[0x64ee178])
                else:
                    assert kind == 9 and (d in GOT or d == 0x64df508)
                    field["dynamic"] = dyn[d]
        result = bp.compare(src, dst, rels)
        assert result["relocation_qualified"] and place(va, src, rels) == dst
        records[va] = dict(start=va, end=va+len(src), symbol=symbol, instructions=len(ends),
                           source_hex=src.hex(), target_hex=dst.hex(),
                           source_body_sha256=bp.digest(src), target_body_sha256=bp.digest(dst),
                           frame=t.fdes[va], unwind=unwind(t, va, obj, idx, dyn),
                           result=result, relocations=rels)
        if va in (0x4879000, 0x4877a40):
            eh, pos, end, _, base = obj._sites[obj.syms[idx][2:4]]
            drops[va] = (obj, eh, base, pos, end)
    first, second = drops[0x4879000], drops[0x4877a40]
    assert first[:3] == second[:3] and first[4] == second[3]
    assert records.keys() == BINDINGS.keys() and tables.keys() == TABLES.keys()
    assert locations.keys() == LOCATIONS.keys()
    top = records.pop(VA)
    top["source_offset"] = 0
    return top, [records[v] for v in sorted(records)], tables, locations


def caller(t):
    parent, pc = 0x4a426f0, 0x4a43784
    sec = t.secs[".text"]
    base = sec["address"]
    text = t.body(base, sec["size"])
    refs = [base+m.start() for m in re.finditer(rb"[\xe8\xe9]", text[:-4])
            if base+m.start()+5+struct.unpack_from("<i", text, m.start()+1)[0] == VA]
    assert refs == [pc]
    ins = {i.address: i for i in decode(t, parent)}
    assert ins[pc].mnemonic == "call" and ins[pc].operands[0].imm == VA
    assert [ins[at].op_str for at in (pc-39, pc-31, pc-23, pc-11, pc-3)] == [
        "qword ptr [rsp + 0x138], rsi", "qword ptr [rsp + 0x140], rdi",
        "qword ptr [rsp + 0x148], 0", "rsi, [rsp + 0x138]", "rdi, rbx"]
    keys = {
        0x4a4421f: (0x90fb8e, "S"), 0x4a44265: (0x90e5a1, "l"),
        0x4a442ab: (0x90e7bc, "r"), 0x4a442f1: (0x90ec53, "p"),
        0x4a44337: (0x910004, "D"), 0x4a4437a: (0x90e9aa, "u"),
    }
    fmt = b"\x11duplicate field `\xc0\x01`\0"
    for at, (addr, key) in keys.items():
        assert ins[at].mnemonic == "lea" and at+7+ins[at].disp == addr
        assert read(t, addr, 1) == key.encode()
        assert ins[at+11].op_str == "qword ptr [rsp + 8], 1"
        assert at+47+ins[at+40].disp == 0x43351a and read(t, 0x43351a, len(fmt)) == fmt
    return dict(frame=t.fdes[parent], site=pc, direct_rel32_refs=refs, keys=keys,
                setup=t.body(pc-39, 44).hex(), duplicate_format=fmt.hex())


def controls(t, dyn, rec):
    src, dst = bytes.fromhex(rec["source_hex"]), bytes.fromhex(rec["target_hex"])
    rels = rec["relocations"]
    assert len(src) == N and len(rels) == 28 and rec["instructions"] == 348
    mask = [(r["offset"], 4) for r in rels]
    copies = [v for v, f in t.fdes.items() if f["end"] == v+N and uw.same_code(src, mask, t.body(v, N))]
    assert copies == [VA] and all(t.body(VA+i, N) != dst for i in (-1, 1))
    for i, field in enumerate(rels):
        wrong = rels.copy()
        wrong[i] = dict(field, symbol_va=field["symbol_va"]+1)
        assert place(VA, src, wrong) != dst
    linked = place(VA, src, rels)
    for bit in range(N*8):
        changed = bytearray(dst)
        changed[bit//8] ^= 1 << (bit % 8)
        assert changed != linked
    (obj, idx), _ = objects("optional_time")
    bad = contents(obj, idx)
    assert len(bad) == 1777 and len(fields(obj, idx)) == 32

    # Replay with altered table references and metadata in private memory.
    def must_fail(test_dyn):
        try:
            compare("a", t, test_dyn)
        except (AssertionError, ValueError):
            return
        raise AssertionError("control was accepted")

    for slot in TABLES:
        k, s, ad = dyn[slot+24]
        must_fail(dyn | {slot+24: (k, s, ad+1)})
    frame = t.fdes[VA]
    changes = [(".eh_frame", frame["fde"]+12), (".eh_frame", frame["cie"]+24),
               (".gcc_except_table", frame["lsda"]+5), (".gcc_except_table", frame["lsda"]+71)]
    original = t.data
    try:
        t.data = bytearray(original)
        for section, addr in changes:
            at = t._offset(section, addr)
            t.data[at] ^= 1
            must_fail(dyn)
            t.data[at] ^= 1
    finally:
        t.data = original
    return dict(copies=copies, shifted_starts=[VA-1, VA+1], wrong_destinations=len(rels),
                single_bits=N*8, wrong_tables=len(TABLES), metadata_flips=changes,
                optional_time=dict(symbol=obj.symbol(idx), source_hex=bad.hex(),
                                   sha256=bp.digest(bad), relocations=fields(obj, idx)))


def build_delta(records, bodies_sha, census_sha):
    rec, = records
    assert (rec["start"], rec["end"]) == (VA, VA+N) and rec["result"]["relocation_qualified"]
    base = HERE.relative_to(ROOT).as_posix()
    data, evidence = base + "/bodies.bin", base + "/census.json"
    w = dict(id=WINDOW_PREFIX + format(VA, "x"), target="node115", component="risk",
             dependency="vendored-crates", label="serde_core copied-byte visitor, perpetual user state",
             start=VA, end=VA+N, target_body_sha256=rec["target_body_sha256"],
             source_kind="Rust 1.95.0 ThinLTO serde_core 1.0.229, rmp-serde error",
             boundary_basis="Full #115 FDE, caller 0x4a426f0, six Expected tables and visit_seq STT_FUNC",
             source=dict(path=data, encoding="binary", offset=0, length=N, body_sha256=bodies_sha),
             evidence=evidence, relocations=dict(path=evidence, pointer=["records", 0, "relocations"]))
    return dict(windows=[w], evidence_sha256={data: bodies_sha, evidence: census_sha})


# A checkout can change Cargo's local dependency IDs and LLVM module IDs.
# Rename *only* these tokens, consistently across definitions and references.
# Distinct tokens retain distinct identities, even for equally numbered anon items.
LOCAL_ID = re.compile(
    r"(?P<crate>(?<=Cs)[0-9A-Za-z]{1,11}(?=_(?:10serde_core|9rmp_serde)))"
    r"|(?P<legacy>(?<=3fmt17h)[0-9a-f]{16}(?=E\Z))"
    r"|(?P<anon>(?<=anon\.)[0-9a-f]{32}(?=\.[0-9]+(?:\.llvm\.[0-9]+)?\Z))"
    r"|(?P<llvm>(?<=\.llvm\.)[0-9]{1,20}\Z)"
)


def replay_key(raw):
    """Compare separate checkouts only after each has independently passed compare()."""
    doc = bp.loads_evidence(raw)
    names = {}

    def token(m):
        key = (m.lastgroup, m[0])
        return f"<{m.lastgroup}:{names.setdefault(key, len(names))}>"

    def symbol(name):
        assert "<" not in name and ">" not in name
        return LOCAL_ID.sub(token, name)

    rows = doc["records"] + doc["helpers"]
    for group in (rows, [doc["controls"]["optional_time"]]):
        indices = {}
        for record in group:
            record["symbol"] = symbol(record["symbol"])
            for field in record["relocations"]:
                field["symbol"] = symbol(field["symbol"])
                ix = field["symbol_index"]
                assert type(ix) is int and 0 < ix < 2**32
                field["symbol_index"] = indices.setdefault(ix, len(indices))
    for table in doc["tables"].values():
        table["method"] = symbol(table["method"])

    # The two adjacent drop FDEs can move together within the object. Only
    # their local CIE distances change. Keep all linked FDEs byte-exact.
    drops = {r["start"]: r["unwind"] for r in doc["helpers"]}
    first, second = drops[0x4879000], drops[0x4877a40]
    assert first["object_cie"] == second["object_cie"]
    for i, unwind in enumerate((first, second)):
        fde = bytes.fromhex(unwind["object_fde"])
        assert len(fde) == 20
        back, = struct.unpack_from("<I", fde, 4)
        if i == 0:
            base = back
            assert base % 4 == 0 and base >= 4 + len(bytes.fromhex(first["object_cie"]))
        assert back == base + i * len(fde)
        unwind["object_fde"] = (fde[:4] + struct.pack("<I", back-base) + fde[8:]).hex()
    return json.dumps(doc, sort_keys=True)


def verify_capture(name, fresh):
    recorded = (HERE/name).read_bytes()
    if name == "census.json" and recorded != fresh:
        manifest = (HERE/"MANIFEST.sha256").read_text().splitlines()
        assert f"{bp.digest(recorded)}  {name}" in manifest
        assert replay_key(recorded) == replay_key(fresh), "cross-checkout census differs"
    else:
        assert recorded == fresh
    # Report the digest of the installed evidence, including original compiler IDs.
    print(bp.digest(recorded), name)


def main():
    if not __debug__ or sys.argv[1:] not in ([], ["--write"]):
        raise SystemExit("enable assertions and use only optional --write")
    t = uw.load_target()
    assert bp.digest(t.data) == SHA
    dyn = dynamic(t)
    print("Linux x86-64 node #115", SHA)
    rec, helpers, tables, locations = compare("a", t, dyn)
    assert (rec, helpers, tables, locations) == compare("b", t, dyn)
    rec["caller"] = caller(t)
    control = controls(t, dyn, rec)
    doc = dict(target_sha256=SHA, baseline=BASE, records=[rec], helpers=helpers,
               tables=tables, locations=locations, controls=control)
    for name, data in [("bodies.bin", bytes.fromhex(rec["source_hex"])),
                       ("census.json", (json.dumps(doc, indent=2, sort_keys=True)+"\n").encode())]:
        if sys.argv[1:]:
            (HERE/name).write_bytes(data)
        verify_capture(name, data)
    print("builds a and b identical for all compared records")
    for r in [rec, *helpers]:
        s, u = r["result"], r["unwind"]
        print(hex(r["start"]), r["instructions"], "instructions,", s["raw_equal_bytes"], "/",
              s["bytes"], "raw,", len(r["relocations"]), "RELA, placed code and unwind equal,",
              len(u["lsda"])//2, "LSDA bytes")
    print("direct caller", hex(rec["caller"]["site"]), "six fields, six tables, two source locations")
    print("unique shape, 13632 bit changes, 28 misplacements, six wrong vtables, four metadata changes rejected")
    print("Option<Time> control 1777 bytes, 32 RELA")


if __name__ == "__main__":
    main()
