"""RE-009 #3923. Static comparison of MessagePack optional fields reached from ABCI."""
import argparse
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ITEMS = Path("research/work-items")
sys.path[:0] = ["tools", str(ITEMS/"RE-009-node115-abci-checkpoint-execution"),
                str(ITEMS/"RE-009-node115-abci-hash-batch-identity")]
from verify import Target, compare, operands, require, sha
from links import imports, location
import unwind_compare_115 as uw

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
WIRE = ITEMS/"RE-004-node115-wire-qty-decimal-string"
SHARD = Path("research/byte-windows/abci-optional-fields.json")
GOT, RESUME, WQ = 0x64df4a0, 0x63f0a50, 0x41c57f0
ELEMENT = "14SerializeTuple17serialize_elementy"
END = "14SerializeTuple3end"
MARKER = "6Marker5to_u8"
RESERVE = "do_reserve_and_handle"
FREE = (GOT, "_rjem_sdallocx")
UNWIND = (RESUME, "_Unwind_Resume")


def pair(array, first, uint, marker, end, grow, reserve):
    return [(array, "write_array_len"), (first, ELEMENT), (array, "write_array_len"),
            (uint, "write_uint"), FREE, (marker, MARKER), (end, END), FREE,
            (grow, "finish_grow"), (reserve, RESERVE), FREE, UNWIND]


WRITE = (0x41c6110, "write_str")
CALLS = {
    0x226a6d0: pair(0x25e7940, 0x2297b60, 0x25e9c70, 0x25eab50, 0x22997f0, 0x231dc90, 0x231e050),
    0x4199910: pair(0x3d50270, 0x41d2670, 0x3d517e0, 0x3d52310, 0x41d3f60, 0x43bd550, 0x43bd910),
    0x4215940: [(WQ, "wire_qty_to_string"), (0x3d4f6d0, "write_map_len"),
                (0x3d50270, "write_array_len"), (0x459100, b"isMarket"), WRITE,
                (0x3d52310, MARKER), (0x7c8b54, b"triggerPx"), WRITE, WRITE,
                (0x45a054, b"tpsl"), WRITE, (0x7d0de1, b"sl"), WRITE,
                (0x7d0ddf, b"tp"), WRITE, (0x43bd550, "finish_grow"), FREE,
                (0x43bd910, RESERVE), FREE, UNWIND],
}
# start, extent, caller, key VA, key, reference pc, writer, transfer
CASES = {
    "i": [(0x226a6d0, 701, 0x2ce8220, 0x60cb0e, b"i", 0x14, 0x25e8750, 0x8b),
          (0x4199910, 701, 0x3d2fdc0, 0x7b9dad, b"i", 0x14, 0x41c6110, 0x8b)],
    "trigger": [(0x4215940, 644, 0x4497bc0, 0x7d0f35, b"trigger", 0xa5, 0x41c6110, 0xc8)],
}


def read_function(obj, section, start, size):
    code, spans = obj.body(section, start, size)
    require(code == obj.section(section) and start == 0, "whole text section")
    fields = []
    for off, (kind, i, add) in sorted(obj.relocations(section).items()):
        literal = None
        if kind == 2:
            _, _, sec, pos, n = obj.syms[i]
            if obj.section_name(sec).startswith(".rodata."):
                data = obj.section(sec)
                literal = data[pos:pos+n] if n else data[pos:]
        fields.append((dict(offset=off, width=4, kind=kind, addend=add), obj.symbol(i), literal))
    require(tuple((r["offset"], 4) for r, _, _ in fields) == spans, "unexpected masking")
    return code, fields


def build(work, label, mode):
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        d = Path(tmp)
        vendor = Path("src/node-runtime/vendor/rmp-serde-1.3.0")
        shutil.copytree(vendor/"src", d/"rmp/src")
        shutil.copyfile(vendor/"README.md", d/"rmp/README.md")
        enc = d/"rmp/src/encode.rs"
        text = enc.read_text(encoding="utf-8").replace("\nstruct FallibleWriter(", "\npub struct FallibleWriter(")
        src = (HERE/f"{label}.rs").read_text(encoding="utf-8")
        if label == "trigger":
            (d/"l1/src").mkdir(parents=True)
            shutil.copyfile(WIRE/"harness/l1/src/wire_qty.rs", d/"l1/src/wire_qty.rs")
            if mode != "control":
                lines = text.splitlines(keepends=True)
                cond = "if self.se.config.is_named {"
                require(cond in lines[423], "SerializeStruct guard")
                lines[423] = lines[423].replace(cond, "if u8::from(self.se.config.is_named) == 1 {")
                text = "".join(lines)
        elif mode == "control":
            src = "\n".join(line for line in src.splitlines() if "to_vec(&vec!" not in line) + "\n"
        enc.write_text(text, encoding="utf-8")
        (d/"main.rs").write_text(src, encoding="utf-8")
        subprocess.run(["bash", HERE/"build.sh", work, label, mode], cwd=d, check=True,
                       stdout=subprocess.PIPE)
        functions = {}
        for path in sorted(d.glob("out.out.*.rcgu.o")):
            obj = uw.Object(path.read_bytes())
            for names, sec, off, size in obj.functions():
                for name in names:
                    functions[name] = (obj, sec, off, size)
        needles = ("14serialize_some", "4KeyI") if label == "i" else ("7TriggerNt", "9serialize")
        name, = [n for n in functions if "14FallibleWriter" in n and all(k in n for k in needles)]
        obj, sec, off, size = functions[name]
        code, fields = read_function(obj, sec, off, size)
        direct = {sym: read_function(*functions[sym]) for row, sym, _ in fields
                  if row["kind"] == 4 and sym != "_Unwind_Resume"}
        return name, code, fields, obj.frame(sec, off), direct


def refs(t, va, code):
    return operands(t.disassemble(va, code), va, va+len(code))


def check_parent(t, case):
    va, _, parent, key, literal, key_pc, writer, transfer = case
    body = t.body(parent)
    edges = {i.address-parent:(i, dest) for i, dest in refs(t, parent, body).values()}
    jump, target = edges[transfer]
    require(edges[key_pc][1] == key and t.read(key, len(literal)) == literal, "key")
    op, dest = edges[0x2c if literal == b"i" else 0xb4]
    require(op.mnemonic == "call" and dest == writer and target == va, "parent calls")
    container = None
    if literal == b"i":
        caller, call_pc, msc = {
            0x2ce8220: (0x2ce9840, 0x2ce9bb1, 0x60d0e7),
            0x3d2fdc0: (0x3d2f090, 0x3d2f3d4, 0x7b9f57),
        }[parent]
        outer = t.body(caller)
        anchors = {i.address:dest for i,dest in refs(t, caller, outer).values()}
        require(anchors[call_pc] == parent and anchors[caller+0x27] == msc and
                t.read(msc, 3) == b"msc" and anchors[caller+0x36] == writer,
                "ExchangeMisc writer")
        require(t.read(call_pc-15, 7) == bytes.fromhex("498d97a0000000"), "i at +0xa0")
        container = dict(start=hex(caller), sha256=sha(outer), site=hex(call_pc),
                         key="msc", key_address=hex(msc), field_offset=0xa0)
        require(len(body) == 316 and jump.mnemonic == "jmp", "option tail")
        require(body[0x40:0x44] == bytes.fromhex("807a0802"), "option niche")
        require(body[0x6c:0x70] == bytes.fromhex("c60430c0"), "nil marker")
    else:
        require(len(body) == 407 and jump.mnemonic == "call", "OrderTypeWire call")
        require(body[0x14:0x18] == bytes.fromhex("807e0902"), "trigger discriminant")
    return dict(container=container, start=hex(parent), length=len(body), sha256=sha(body), key=literal.decode(),
                key_address=hex(key), key_writer=hex(writer), site=hex(jump.address),
                transfer=jump.mnemonic, transfer_bytes=bytes(jump.bytes).hex())


def helper(t, dest, role, entry):
    code, fields = entry
    raw = t.body(dest)
    rows = [r for r, _, _ in fields]
    record = dict(role=role, source_length=len(code), source_sha256=sha(code),
                  target_length=len(raw), target_sha256=sha(raw))
    if len(raw) == len(code):
        record["comparison"] = compare(code, raw, rows)
        require(record["comparison"]["relocation_qualified"], role)
        record["relocations"] = rows
    else:
        require(role in (END, "write_uint"), f"unexpected helper length: {role}")
    if dest == WQ:
        require(code == (WIRE/"bodies.bin").read_bytes() and len(code) == 915, "wire quantity")
        require(location(t, 0x6482050) == "wire_qty.rs:29:48", "checked decimal conversion")
        record["location"] = "wire_qty.rs:29:48"
    return record


def validate(t, image, case, model, offset):
    va, size = case[:2]
    name, code, fields, frame, direct = model
    raw = t.body(va)
    rows = [r for r, _, _ in fields]
    require(len(raw) == size == len(code), "extent")
    score = compare(code, raw, rows)
    require(score["relocation_qualified"], hex(va))
    parent = check_parent(t, case)
    native = image.frame(va)
    require(uw.cause(frame, native) in ("equal", "padding"), f"unwind {uw.differences(frame, native)}")
    require(frame["personality"] == "rust_eh_personality" and frame["lsda"] == native["lsda"]
            and frame["sites"] == native["sites"] and bool(frame["sites"]), "exception table")
    edges = refs(t, va, raw)
    require(set(edges) == {r["offset"] for r in rows}, "all external references")
    bindings, helpers, placed, by_name = [], {}, bytearray(code), {}
    for (row, sym, literal), (dest, role) in zip(fields, CALLS[va], strict=True):
        off = row["offset"]
        op, got = edges[off]
        require(dest == got and row["addend"] == -4 and code[off:off+4] == bytes(4), hex(dest))
        require(by_name.setdefault(sym, dest) == dest, "symbol has conflicting bindings")
        edge = dict(site=hex(op.address), destination=hex(dest), symbol=sym)
        if isinstance(role, bytes):
            require(row["kind"] == 2 and op.mnemonic == "lea" and
                    literal == role == t.read(dest, len(role)), "key data")
            edge["literal"] = role.decode()
        else:
            require(op.mnemonic == "call" and role in sym and row["kind"] == (9 if dest == GOT else 4),
                    f"{sym} -> {dest:#x}")
            if dest == GOT:
                edge["dynamic_binding"] = hex(t.relative[dest])
            elif dest != RESUME and dest not in helpers:
                helpers[dest] = helper(t, dest, role, direct[sym])
        bindings.append(edge)
        struct.pack_into("<i", placed, off, dest-va-off-4)
    require(placed == raw, "placed bytes")
    if size == 701:
        # Confirm the first element's fallback and value routes both reach
        # the very same unsigned writer as the outer tuple's buffer loop.
        array, first, _, uint = [dest for dest, _ in CALLS[va][:4]]
        require([v for _,v in refs(t, first, t.body(first)).values()] == [array,uint,GOT,uint],
                "tuple element")
    by_offset = {pos:(row["offset"], dest) for row, (dest, _) in zip(rows, CALLS[va], strict=True)
                 for pos in range(row["offset"], row["offset"]+4)}
    for pos in range(size):
        changed = bytearray(raw)
        changed[pos] ^= 1
        matched = compare(code, changed, rows)["relocation_qualified"]
        if pos in by_offset:
            off, expected = by_offset[pos]
            require(matched and refs(t, va, changed)[off][1] != expected, "operand mutation")
        else:
            require(not matched, "fixed byte mutation")
    peers = [addr for addr, f in t.fdes.items() if f["end"]-addr == size]
    hits = [hex(addr) for addr in peers if compare(code, t.body(addr), rows)["relocation_qualified"]]
    expected = ["0x226a6d0", "0x4199910"] if size == 701 else [
        "0x2763760", "0x4215940", "0x518e0e0"]
    require(hits == expected, "peer scan")
    print(hex(va), "bytes", size, "raw", score["raw_equal_bytes"], "fixed",
          score["non_relocation_bytes"], "bound", len(rows), "placed", len(placed),
          "unwind", uw.cause(frame, native), "LSDA", len(frame["lsda"]), "peers", len(peers), hits)
    print("parent",parent["site"],parent["key"],"direct helpers source/target",
          [f"{v:#x} {h['source_length']}/{h['target_length']}" for v,h in helpers.items()])
    return dict(start=va, end=va+size, parent=parent, fde=hex(t.fdes[va]["fde"]),
                source_symbol=name, source_offset=offset, source_body_sha256=sha(code),
                target_body_sha256=sha(raw), comparison=score, relocations=rows, bindings=bindings,
                source_frame=frame, target_frame=native, peers=len(peers), hits=hits,
                helpers={hex(v):h for v,h in helpers.items()})


def shard(records):
    rows = []
    folder = ITEMS/HERE.name
    for i, r in enumerate(records):
        va = r["start"]
        # Trigger already has an exact-copies-differing-callees entry.
        if r["parent"]["key"] != "i":
            continue
        label = "ABCI i field, rmp-serde 1.3.0 serialize_some over a (u64, bool) pair"
        row = dict(id=f"node115-abci-optional-fields-{va:x}", target="node115",
                   component="abci", dependency="vendored-crates", label=label,
                   start=va, end=r["end"], target_body_sha256=r["target_body_sha256"],
                   source_kind="rustc 1.95.0 ThinLTO unplaced STT_FUNC",
                   boundary_basis="Complete text FDE and compiler section, parent, references and unwind checked",
                   evidence=str(folder/"census.json"),
                   source=dict(path=str(folder/"bodies.bin"), encoding="binary",
                               offset=r["source_offset"], length=r["end"]-va,
                               body_sha256=r["source_body_sha256"]),
                   relocations=dict(path=str(folder/"census.json"), pointer=["records",i,"relocations"]))
        rows.append(row)
    return {"schema_version":1, "windows":rows}


def stable(data):
    # The ThinLTO suffix is a module hash. Preserve equality classes.
    found = {}
    return re.sub(rb"\.llvm\.[0-9]+|anon\.[0-9a-f]{32}", lambda m:
                  found.setdefault(m[0], f"@{len(found)}".encode()), data)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("work", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    t = Target()
    require(sha(t.data) == SHA, "node digest")
    require(t.relative[GOT] == 0x635de30 and imports(t)[RESUME] == "_Unwind_Resume", "imports")
    image = uw.Image(t.data, uw.TARGET_NAMES)
    print("node #115", SHA)
    records, data, controls = [], b"", {}
    for label, cases in CASES.items():
        model = build(args.work, label, "test")
        require(model == build(args.work, label, "repeat"), f"repeat {label}")
        for case in cases:
            records.append(validate(t, image, case, model, len(data)))
        data += model[1]
        _, code, fields, _, _ = build(args.work, label, "control")
        alt = dict(length=len(code), sha256=sha(code))
        if len(code) == cases[0][1]:
            alt["comparison"] = compare(code, t.body(cases[0][0]), [r for r,_,_ in fields])
            require(not alt["comparison"]["relocation_qualified"], label)
        controls[label] = alt
        print(label, "control",len(code),sha(code),alt.get("comparison",{}).get(
              "non_relocation_difference_offsets", "different extent"))
    require(data[701:] == (ITEMS/"RE-005-i3912-trigger-writers/bodies.bin").read_bytes()[889:],
            "Trigger object changed")
    doc = dict(target_sha256=SHA, records=records, controls=controls, locks={
        n:sha((ITEMS/n/"harness/Cargo.lock").read_bytes()) for n in
        ("RE-001-node115-state-json-readers", WIRE.name, "RE-010-node115-l1-shared-hash-byte-matches")})
    for path, expected in [
        (HERE/"bodies.bin", data),
        (HERE/"census.json", json.dumps(doc, indent=2, default=bytes.hex).encode()+b"\n"),
        (SHARD, json.dumps(shard(records), separators=(",", ":")).encode()+b"\n"),
    ]:
        if args.write:
            path.write_bytes(expected)
        if path.name == "census.json":
            require(stable(path.read_bytes()) == stable(expected), "census drift")
        else:
            require(path.read_bytes() == expected, str(path))
    print("PASS two fresh builds per writer, three Rust tests, two controls,",
          sum(r["end"]-r["start"] for r in records), "single-byte mutations")


if __name__ == "__main__":
    main()
