"""Offline only. Compare complete Ust writer sections and their unmodified RELA records."""
import argparse
import json
import re
from pathlib import Path
import struct
import sys

from cases import BORROW, BUFFER, ENUM, PARTITIONS, expected

HERE = Path(__file__).resolve().parent
PACKET = Path("research/work-items") / HERE.name
sys.path.insert(0, "research/work-items/RE-009-i3923-abci-priority-tracker-field")
from verify_pt import Target, SHA, compare, frame, functions, inspect, operands, require, sha

SHARD = Path("research/byte-windows/abci-ust-fields.json")
HARNESS = Path("research/work-items/RE-006-node115-orderbook-twap-writers/harness")
SIZES = {"base": 1810, "key": 1824, "control": 1810, "literal": 1810}
FILES = ("rmp-0.8.14/src/encode/mod.rs", "rmp-0.8.14/src/encode/str.rs",
         "rmp-0.8.14/src/encode/uint.rs", "rmp-0.8.14/src/encode/sint.rs",
         "rmp-0.8.14/src/marker.rs", "rmp-serde-1.3.0/src/encode.rs")


def extract(root):
    results = {}
    for mode, length in SIZES.items():
        folder = root / mode
        paths = sorted(folder.glob("ust.ust.*.rcgu.o"))
        sym, body, fields = next_unique(functions(paths, "ust..Ust"), length)
        literals = {label for r, label in fields if r["kind"] == 2}
        vals, (cie, fde) = inspect(paths, sym, literals)
        rows = []
        helpers = {}
        for r, label in fields:
            row = {**r, "symbol": label}
            if r["kind"] == 2:
                row["literal"] = vals[label].decode()
            elif mode in ("base", "key") and label not in helpers:
                name = label.removeprefix(".text.unlikely.").removeprefix(".text.")
                # Some ThinLTO internal symbols have a per-unit .llvm suffix.
                key = name.split(".llvm.")[0]
                (found, code, refs), = [x for x in functions(paths, key)
                                        if x[0].split(".llvm.")[0] == key]
                helpers[label] = dict(symbol=found, code=code.hex(),
                                      relocations=[dict(r, symbol=s) for r, s in refs])
            rows.append(row)
        if mode in ("base", "key"):
            extra = [("flag", "ust..Flag", 322)]
            if mode == "base":
                extra.append(("enum", "ust..Abstraction", 788))
            for role, token, length in extra:
                found, code, refs = next_unique(functions(paths, token), length)
                helpers[role] = dict(symbol=found, code=code.hex(),
                                     relocations=[dict(r, symbol=s) for r, s in refs])
        src = (folder / "ust.rs").read_bytes()
        expected_src = (HERE / "ust.rs").read_bytes()
        if mode == "control":
            expected_src = expected_src.replace(b'serialize_field("no",', b'serialize_field("on",')
        if mode == "literal":
            expected_src = expected_src.replace(b'serialize_field("r",', b'serialize_field("q",')
        require(src == expected_src, "variant source")
        results[mode] = dict(symbol=sym, code=body.hex(), relocations=rows,
                             cie=cie.hex(), fde=fde.hex(), source_sha256=sha(src), helpers=helpers)
    require((root / "harness/Cargo.lock").read_bytes() == (HARNESS / "Cargo.lock").read_bytes(),
            "lockfile")
    results["inputs"] = {p: sha((root / p).read_bytes()) for p in FILES}
    return results


def next_unique(items, length):
    row, = [x for x in items if len(x[1]) == length]
    return row


def decode(t, a):
    body = t.body(a)
    ins = t.disassemble(a, body)
    return ins, operands(ins, a, a + len(body))


def parents(t, part):
    data, sequence, direct_site, buffered_site, direct, buffered = PARTITIONS[part]
    seq, edges = decode(t, sequence)
    seq_calls = {i.address: x for i, x in edges.values() if i.mnemonic == "call"}
    require(seq_calls[direct_site] == direct and seq_calls[buffered_site] == buffered, "row calls")
    index = {i.address: i for i in seq}
    for a in [direct_site, buffered_site]:
        op = index[a - 7]
        require((op.mnemonic, op.op_str) == ("lea", "rsi, [r13 + 8]"), "row position")
    require(sum(i.mnemonic == "add" and i.op_str == "r13, 0x60" for i in seq) >= 2, "row stride")
    outer = []
    for parent, key, lea, site, offset in data:
        code, refs = decode(t, parent)
        observed = {i.address: (i.mnemonic, x) for i, x in refs.values()}
        require(observed[lea] == ("lea", key) and t.read(key, 3) == b"ust", "ust key")
        require(observed[lea + 15] == ("call", BORROW[part][5]) and
                observed[site] == ("call", sequence), "outer calls")
        require(any(i.address == lea + 7 and i.mnemonic == "mov" and i.op_str == "edx, 3"
                    for i in code), "ust length")
        require(any(lea < i.address < site and i.mnemonic == "lea" and
                    i.op_str == f"rdx, [r15 + {offset:#x}]" for i in code), "collection position")
        outer.append(dict(start=parent, key=key, load=lea, site=site, collection_offset=offset))
    return dict(outer=outer, sequence=sequence, direct_site=direct_site, direct=direct,
                buffered_site=buffered_site, buffered=buffered)


def bytes_written(ins):
    return [i.bytes[-1] for i in ins if i.mnemonic == "mov" and
            i.op_str.startswith("byte ptr [") and i.bytes[0] == 0xc6]


def check_enums(t, part):
    direct, buffered, flag, s_key, v_key = ENUM[part]
    key_field, s_field, reserve = BUFFER[part][-3:]
    key_ins, key_edges = decode(t, key_field)
    if part:
        require([x for _, x in key_edges.values()] == [buffered, reserve, reserve] and
                bytes_written(key_ins) == [0xa1, ord("a")], "constant a field")
    else:
        require([x for _, x in key_edges.values()] == [BUFFER[part][7], 0x5ed130] +
                [reserve] * 10, "dynamic a field")
    tables = []
    for va in (direct, buffered):
        ins, refs = decode(t, va)
        (j,) = [k for k, i in enumerate(ins) if i.mnemonic == "movsxd" and "*4" in i.op_str]
        base = ins[j-1]
        require(base.mnemonic == "lea" and "rip" in base.op_str and
                ins[j+1].mnemonic == "add" and ins[j+2].mnemonic == "jmp", "jump table")
        a = base.address + base.size + base.disp
        entries = []
        offsets = struct.unpack("<5i", t.read(a, 20))
        starts = {i.address: p for p, i in enumerate(ins)}
        for off, tag in zip(offsets, b"eizup", strict=True):
            first = starts[a + off]
            if va == direct:
                literal, = [i for i in ins[first:first+2] if
                            i.mnemonic == "lea" and i.op_str.startswith("rsi, [rip")]
                require(t.read(literal.address + literal.size + literal.disp, 1) == bytes([tag]),
                        "borrowed abstraction tag")
            else:
                require(bytes_written(ins[first:first+14])[:2] == [0xa1, tag], "buffered abstraction tag")
            entries.append(dict(displacement=off, arm=a+off, tag=chr(tag)))
        tables.append(dict(start=va, table=a, entries=entries))
    sw, refs = decode(t, s_field)
    require([x for _, x in refs.values()] == [flag, reserve, reserve, reserve] and
            bytes_written(sw) == [0xa1, ord("s"), 0xc0], "s header and None")
    branch, = [j for j, i in enumerate(sw) if i.mnemonic == "cmp" and i.op_str == "byte ptr [rdx], 2"]
    op = sw[branch+1]
    require(op.mnemonic == "jne" and t.read(op.operands[0].imm, 3) == bytes.fromhex("4889d6") and
            any(i.mnemonic == "jmp" and dest == flag for i, dest in refs.values()), "Some tail")
    flag_ins, edges = decode(t, flag)
    require(bytes_written(flag_ins) == [0xa1, ord("v"), 0xa1, ord("s")] and
            [x for _, x in edges.values()] == [reserve] * 4, "buffered two-tag enum")
    compare_site, = [j for j, i in enumerate(flag_ins) if i.mnemonic == "cmp" and
                     i.op_str == "byte ptr [rsi], 1"]
    split = flag_ins[compare_site+1]
    require(split.mnemonic == "jne" and bytes_written([i for i in flag_ins[compare_site+2:]
            if i.address < split.operands[0].imm]) == [0xa1, ord("v")], "buffered s dispatch")
    _, _, _, _, _, string, _, sf, grow, _ = BORROW[part]
    sf_ins, edges = decode(t, sf)
    require([x for _, x in edges.values()] == [s_key, string, v_key, s_key, string, grow, reserve]
            and t.read(s_key, 1) == b"s" and t.read(v_key, 1) == b"v", "borrowed s bindings")
    present, = [j for j, i in enumerate(sf_ins) if i.mnemonic == "cmp" and i.op_str == "bpl, 1"]
    cut = sf_ins[present+1]
    tags = {i.address:x for i, x in edges.values() if i.mnemonic == "lea"}
    require(cut.mnemonic == "jne" and tags[cut.operands[0].imm] == s_key and
            tags[sf_ins[present+2].address] == v_key, "borrowed s dispatch")
    return dict(abstraction=tables, borrowed_s=sf, buffered_s=s_field, flag=flag,
                flag_sha256=sha(t.body(flag)), literals=dict(s=s_key, v=v_key))


def measure(t, part, candidate):
    start = PARTITIONS[part][-1]
    native = t.body(start)
    src = bytes.fromhex(candidate["code"])
    slots = candidate["relocations"]
    result = compare(src, native, slots)
    require(result["relocation_qualified"], "writer fixed bytes")
    ins, external = decode(t, start)
    require(list(external) == [r["offset"] for r in slots], "complete operand coverage")
    helpers = {}
    bindings = []
    for r, (role, dest) in zip(slots, expected(part, True), strict=True):
        off = r["offset"]
        op, addr = external[off]
        is_data = isinstance(role, bytes)
        require((r["kind"], r["width"], r["addend"]) == (2 if is_data else 4, 4, -4)
                and src[off:off+4] == bytes(4), "unexpected RELA")
        require(addr == dest and op.mnemonic == ("lea" if is_data else "call"), "wrong endpoint")
        if is_data:
            require(r["literal"].encode() == role == t.read(addr, len(role)), "literal binding")
        else:
            label = r["symbol"]
            require(role + "17h" in label, "callee symbol")
            b = candidate["helpers"][label]
            obj = bytes.fromhex(b["code"])
            ref = t.body(addr)
            cmp = compare(obj, ref, b["relocations"]) if len(obj) == len(ref) else None
            helpers[hex(addr)] = dict(role=role, source_bytes=len(obj), target_bytes=len(ref),
                                      target_sha256=sha(ref), comparison=cmp)
        bindings.append(dict(offset=off, site=op.address, destination=dest,
                             role=role.decode() if is_data else role))
    for role, dest in [("flag", ENUM[part][2]), ("enum", ENUM[part][1])]:
        if role == "enum" and part == 0:
            continue
        item = candidate["helpers"][role]
        obj = bytes.fromhex(item["code"])
        ref = t.body(dest)
        cmp = compare(obj, ref, item["relocations"])
        require(cmp["relocation_qualified"], "enum body")
        helpers[hex(dest)] = dict(role=role, source_bytes=len(obj), target_bytes=len(ref),
                                  target_sha256=sha(ref), comparison=cmp)
    fr = t.fdes[start]
    cie = bytes.fromhex(candidate["cie"])
    fde = bytearray.fromhex(candidate["fde"])
    require(fr["lsda"] is None and cie == frame(t.read, fr["cie"]), "zR CIE")
    require(fde[8:12] == bytes(4) and len(fde) == 80, "unplaced PC")
    struct.pack_into("<Ii", fde, 4, fr["fde"] + 4 - fr["cie"], start - fr["fde"] - 8)
    require(fde == frame(t.read, fr["fde"]), "placed FDE")
    return dict(start=start, end=start+len(src), target_body_sha256=sha(native),
                source_body_sha256=sha(src), target=native.hex(), comparison=result,
                relocations=slots, bindings=bindings, frame=fr, placed_fde=fde.hex(),
                callers=parents(t, part), enums=check_enums(t, part), helpers=helpers)


def validate_repeat(first, second):
    """Object-local symbol suffixes and the CIE's section position are build-specific."""
    def signature(doc):
        copy = json.loads(json.dumps(doc))
        for mode in SIZES:
            fde = copy[mode]["fde"]
            # Each reference was followed to the actual CIE by inspect().
            copy[mode]["fde"] = fde[:8] + fde[16:]
        s = json.dumps(copy, sort_keys=True)
        s = re.sub(r'17h[0-9a-f]{16}E', '17hHASH', s)
        s = re.sub(r'\.llvm\.[0-9]+', '.llvm.UNIT', s)
        return re.sub(r'anon\.[0-9a-f]{32}\.', 'anon.UNIT.', s)

    require(signature(first) == signature(second), "repeat build drift")


def perturb(t, record, code):
    start = record["start"]
    body = t.body(start)
    slots = record["relocations"]
    fields = {row["offset"] + j for row in slots for j in range(4)}
    for i in range(len(body)):
        wrong = bytearray(body)
        wrong[i] ^= 1
        require(compare(code, wrong, slots)["relocation_qualified"] == (i in fields), "bit flip")
    for binding in record["bindings"]:
        off = binding["offset"]
        wrong = bytearray(body)
        wrong[off] ^= 1
        refs = operands(t.disassemble(start, bytes(wrong)), start, start+len(body))
        require(refs[off][1] != binding["destination"], "masked operand")
    for wrong in (body[:-1], body+b"\0"):
        try:
            compare(code, wrong, slots)
        except ValueError as e:
            require("extent" in str(e), "extent rejection")
        else:
            raise ValueError("invalid extent accepted")
    return dict(fixed_bit_flips=len(body)-len(fields), displaced_operands=len(slots),
                invalid_lengths=2)


def register(records):
    windows = []
    path = str(PACKET / "records.json")
    for i, row in enumerate(records):
        start = row["start"]
        name = "dynamic" if start == 0x2414400 else "constant"
        windows.append(dict(id=f"node115-abci-ust-fields-{start:x}", target="node115",
                            component="abci", label=f"Ust MessagePack buffered row, {name} a key ({start:#x})",
                            source_kind="rustc 1.95.0 ThinLTO unplaced compiler section",
                            start=start, end=row["end"], target_body_sha256=row["target_body_sha256"],
                            evidence=path,
                            boundary_basis="Complete #115 FDE and STT_FUNC, checked sequence, operands, CIE and FDE",
                            source=dict(path=str(PACKET / "bodies.bin"), encoding="binary",
                                        offset=row["source_offset"], length=row["end"]-start,
                                        body_sha256=row["source_body_sha256"]),
                            relocations=dict(path=path, pointer=["records", i, "relocations"])))
    return dict(schema_version=1, windows=windows)


def dump(doc):
    return (json.dumps(doc, indent=2) + "\n").encode()


def run():
    parser = argparse.ArgumentParser()
    parser.add_argument("builds", nargs="*", type=Path)
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    require(len(args.builds) in (0, 2) and (not args.save or len(args.builds) == 2), "two build paths")
    t = Target()
    print("RE-009 #3923 node115", SHA)
    capture = HERE / "compiler.json"
    if args.builds:
        a, b = args.builds
        require(a.resolve() != b.resolve(), "separate roots")
        fresh = extract(a)
        repeat = extract(b)
        validate_repeat(fresh, repeat)
        print("Two fresh builds agree on writer and helper sections, RELA shapes, literals and frame programs")
        if args.save:
            capture.write_bytes(dump(fresh))
    candidates = json.loads(capture.read_bytes())
    if args.builds:
        validate_repeat(candidates, fresh)
    for mode, n in SIZES.items():
        require(len(bytes.fromhex(candidates[mode]["code"])) == n, "compiler extent")
    src = bytes.fromhex(candidates["key"]["code"]) + bytes.fromhex(candidates["base"]["code"])
    records = []
    for part in range(3):
        mode = "key" if part == 0 else "base"
        data = candidates[mode]
        row = measure(t, part, data)
        row["source_offset"] = 0 if part == 0 else SIZES["key"]
        row["controls"] = perturb(t, row, bytes.fromhex(data["code"]))
        records.append(row)
        cmp = row["comparison"]
        print(f'{row["start"]:#x}..{row["end"]:#x}', "raw", cmp["raw_equal_bytes"],
              "of", cmp["bytes"], "fixed", cmp["equal_non_relocation_bytes"],
              "of", cmp["non_relocation_bytes"], "RELA", len(row["relocations"]),
              "CIE and FDE agree after placement")
        print("Rejected controls", row["controls"])
        print("Direct and enum helpers", " ".join(
            f'{a}={v["source_bytes"]}/{v["target_bytes"]}' for a, v in row["helpers"].items()))
        print("Qualified helpers", " ".join(a for a,v in row["helpers"].items()
              if v["comparison"] and v["comparison"]["relocation_qualified"]))
    controls = []
    for mode in ("control", "literal"):
        item = candidates[mode]
        ctrl = bytes.fromhex(item["code"])
        cmp = compare(ctrl, t.body(0x421f880), item["relocations"])
        if mode == "control":
            require(len(cmp["non_relocation_difference_offsets"]) == 2, "changed immediate")
        else:
            require(ctrl == bytes.fromhex(candidates["base"]["code"]) and
                    cmp["relocation_qualified"], "same machine code under wrong r key")
            try:
                measure(t, 1, item | dict(helpers=candidates["base"]["helpers"]))
            except ValueError as error:
                require(str(error) == "literal binding", "wrong literal rejection")
            else:
                raise ValueError("changed literal passed")
        print(mode, "fixed differences", cmp["non_relocation_difference_offsets"],
              "keys", [r["literal"] for r in item["relocations"] if "literal" in r])
        controls.append(dict(name=mode, comparison=cmp))
    files = [PACKET/x for x in ("ust.rs", "wire.rs", "build.sh")]
    files += [HARNESS/"Cargo.toml", HARNESS/"Cargo.lock"]
    for name in FILES:
        root = "src/node-runtime/vendor" if name.startswith("rmp-serde") else "src/node115-db/vendor"
        files.append(Path(root)/name)
    doc = dict(node115=SHA, inputs={str(p):sha(p.read_bytes()) for p in files},
               compiler_sha256=sha(capture.read_bytes()), records=records, controls=controls)
    for file, blob in [(HERE/"records.json", dump(doc)), (HERE/"bodies.bin", src),
                       (SHARD, dump(register(records)))]:
        if args.save:
            file.write_bytes(blob)
        require(file.read_bytes() == blob, file.name)
    print("Three Ust writer FDEs, 5444 bytes, 5080 fixed bytes, 91 PC-relative fields")


if __name__ == "__main__":
    run()
