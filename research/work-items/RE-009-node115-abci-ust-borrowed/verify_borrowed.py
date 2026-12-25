"""Rebuild or replay the borrowed Ust serializer and its fallible append. Static only."""
import argparse
import json
from pathlib import Path
import re
import struct
import sys

HERE = Path(__file__).resolve().parent
PACKET = Path("research/work-items") / HERE.name
BUFFERED = PACKET.parent / "RE-009-node115-abci-ust-fields"
sys.path.insert(0, str(BUFFERED))
from verify_rows import (BORROW, BUFFER, FILES, HARNESS, PARTITIONS, SHA, Target,
                         check_enums, compare, decode, dump, expected, frame, functions,
                         inspect, operands, parents, require, sha)

SHARD = Path("research/byte-windows/abci-ust-borrowed.json")
VARIANTS = ("base", "key", "plain", "plain-key", "marker", "literal")
LINKS = {
    # Compiler symbol suffix, GOT cell in #115, R_X86_64_RELATIVE addend.
    "finish_grow": [
        ("_rjem_rallocx", 0x64df580, 0x635a790),
        ("_rjem_realloc", 0x64df588, 0x635a7a0),
        ("_rjem_mallocx", 0x64df590, 0x63577f0),
        ("_rjem_malloc", 0x64df480, 0x6355830),
    ],
    "do_reserve_and_handle": [
        ("raw_vec12handle_error", 0x64df498, 0x141e264),
        None,  # Direct call to this instance's own finish_grow.
        ("raw_vec12handle_error", 0x64df498, 0x141e264),
    ],
}


def source(variant):
    data = (HERE / "ust.rs").read_bytes()
    if variant == "literal":
        data = data.replace(b'serialize_field("r",', b'serialize_field("q",')
    if variant == "marker":
        data = data.replace(b'serialize_field("f", &self.f)', b'serialize_field("f", &false)')
    return data


def token(label):
    return label.removeprefix(".text.unlikely.").removeprefix(".text.").split(".llvm.")[0]


def extract(root):
    result = {}
    require((root / "harness/Cargo.lock").read_bytes() == (HARNESS / "Cargo.lock").read_bytes(),
            "dependency lock")
    result["scratch"] = {p: sha((root / p).read_bytes()) for p in FILES}
    for variant in VARIANTS:
        folder = root / variant
        require((folder / "ust.rs").read_bytes() == source(variant), "variant source")
        paths = sorted(folder.glob("ust.ust.*.rcgu.o"))
        # Keep the FallibleWriter monomorphization. The owned Vec variant
        # reaches do_reserve_and_handle without a direct finish_grow call.
        (name, body, refs), = [
            f for f in functions(paths, "ust..Ust")
            if any("finish_grow17h" in label for _, label in f[2])
        ]
        data, (cie, fde) = inspect(paths, name, {s for r, s in refs if r["kind"] == 2})
        rows = []
        helpers = {}
        for r, label in refs:
            field = dict(r, symbol=label)
            if r["kind"] == 2:
                field["literal"] = data[label].decode()
            elif variant in ("base", "key") and label not in helpers:
                key = token(label)
                (sym, code, slots), = [f for f in functions(paths, key) if token(f[0]) == key]
                helpers[label] = dict(symbol=sym, code=code.hex(),
                                      relocations=[dict(h, symbol=s) for h, s in slots])
            rows.append(field)
        result[variant] = dict(source_sha256=sha(source(variant)), symbol=name, code=body.hex(),
                               relocations=rows, cie=cie.hex(), fde=fde.hex(), helpers=helpers)
    return result


def signature(doc):
    # Object-local CIE distances and compiler name suffixes can differ.
    # inspect() followed each distance to the actual CIE. Keep that CIE,
    # all CFI, RELA shapes, literals and all machine bytes in the comparison.
    copy = json.loads(json.dumps(doc))
    for key in VARIANTS:
        fde = copy[key]["fde"]
        copy[key]["fde"] = fde[:8] + fde[16:]
    text = json.dumps(copy, sort_keys=True)
    text = re.sub(r'17h[0-9a-f]{16}E', '17hHASH', text)
    text = re.sub(r'\.llvm\.[0-9]+', '.llvm.UNIT', text)
    return re.sub(r'anon\.[0-9a-f]{32}\.', 'anon.UNIT.', text)


def allocator_edges(t, part, role, code, fields, address):
    _, ext = decode(t, address)
    require(list(ext) == [r["offset"] for r in fields], "growth edge set")
    edges = []
    for field, spec in zip(fields, LINKS[role], strict=True):
        off = field["offset"]
        op, dest = ext[off]
        require(field["addend"] == -4 and field["width"] == 4 and
                code[off:off + 4] == bytes(4) and op.mnemonic == "call", "allocation RELA")
        if spec is None:
            require(field["kind"] == 4 and "finish_grow17h" in field["symbol"] and
                    dest == BORROW[part][8], "reserve growth call")
            resolved = dest
        else:
            suffix, cell, resolved = spec
            require(field["kind"] == 9 and field["symbol"].endswith(suffix) and
                    dest == cell and t.relative[cell] == resolved, "allocator GOT edge")
        edges.append(dict(offset=off, site=op.address, reference=dest, resolved=resolved))
    return edges


def helper(t, part, candidate, label, role, address):
    unit = candidate["helpers"][label]
    require(token(label) == token(unit["symbol"]) and role + "17h" in label, "helper name")
    code = bytes.fromhex(unit["code"])
    body = t.body(address)
    slots = unit["relocations"]
    result = compare(code, body, slots) if len(code) == len(body) else None
    row = dict(role=role, source_bytes=len(code), target_bytes=len(body),
               source_sha256=sha(code), target_sha256=sha(body), comparison=result)
    if role in LINKS or role in ("convert", "serialize_newtype_struct", "abstraction", "named"):
        require(result and result["relocation_qualified"], role)
    if role in LINKS:
        row["edges"] = allocator_edges(t, part, role, code, slots, address)
    if role == "convert":
        require(not slots and code == body, "marker conversion")
    return row


def growth_path(part, ins, refs):
    # Tie each assertion to a decoded instruction, including the edges
    # between the two marker conversions and the common append.
    cap, length = ("r15", "r12") if part == 0 else ("r12", "r13")
    marker, reserve = BUFFER[part][5], BUFFER[part][-1]
    grow = BORROW[part][8]
    pos = {i.address: n for n, i in enumerate(ins)}

    def calls(addr):
        return [pos[i.address] for i, dest in refs.values() if i.mnemonic == "call" and dest == addr]

    def at(start, *ops):
        actual = [i.mnemonic + " " + i.op_str for i in ins[start:start + len(ops)]]
        require(actual == list(ops), f"append instructions at {ins[start].address:#x}")

    def edge(i, op, dest):
        require(ins[i].mnemonic == op and ins[i].operands[0].imm == ins[dest].address,
                f"branch at {ins[i].address:#x}")

    first, second = calls(marker)
    allocation, = calls(grow)
    fallback, = calls(reserve)
    cmp = f"cmp {cap}, {length}"
    at(first - 6, "mov rbx, qword ptr [r14]", f"mov {cap}, qword ptr [rbx]",
       f"mov {length}, qword ptr [rbx + 0x10]", cmp)
    edge(first - 2, "je", allocation - 10)
    for k in (first, second):
        at(k - 1, "mov edi, 0xc3")
        at(k + 1, cmp)
    edge(first + 2, "je", fallback - 6)
    edge(second + 2, "jne", first + 3)
    at(first + 3, "mov rcx, qword ptr [rbx + 8]", f"mov byte ptr [rcx + {length}], al",
       "inc qword ptr [rbx + 0x10]")
    doubled = "[r12 + r12]" if part == 0 else "[r13*2]"
    at(allocation - 10, f"lea rax, {doubled}", "cmp rax, 9", f"mov {cap}d, 8",
       f"cmovae {cap}, rax", "mov rdx, qword ptr [rbx + 8]", "lea rdi, [rsp + 0x10]",
       "mov r8d, 1", "mov r9d, 1", f"mov rsi, {length}", f"mov rcx, {cap}")
    at(allocation + 1, "cmp byte ptr [rsp + 0x10], 0")
    edge(allocation + 2, "je", allocation + 6)
    at(allocation + 3, "movabs rdx, 0x2600000003", "xor eax, eax")
    error = pos[ins[first - 7].operands[0].imm]
    edge(first - 7, "jne", error)
    edge(allocation + 5, "jmp", error)
    error_tag = "r13" if part == 0 else "rbp"
    require(any(i.mnemonic == "movabs" and i.op_str == f"{error_tag}, 0x8000000000000000"
                for i in ins[:first]), "invalid value tag")
    at(error, "mov rsi, qword ptr [rsp + 0x28]", f"mov qword ptr [rsi], {error_tag}")
    # The two constant-key copies branch back to a shared result tail.
    tail = error + 2
    if part:
        require(ins[tail].mnemonic == "jmp", "shared error tail")
        tail = pos[ins[tail].operands[0].imm]
    at(tail, "mov qword ptr [rsi + 8], rax", "mov qword ptr [rsi + 0x10], rdx")
    at(allocation + 6, "mov rax, qword ptr [rsp + 0x18]", "mov qword ptr [rbx + 8], rax",
       f"mov qword ptr [rbx], {cap}", f"mov {length}, qword ptr [rbx + 0x10]")
    at(fallback - 6, "mov edx, 1", "mov ecx, 1", "mov r8d, 1", "mov rdi, rbx",
       f"mov rsi, {cap}", "mov ebp, eax")
    at(fallback + 1, "mov eax, ebp")
    at(-2, f"mov {length}, qword ptr [rbx + 0x10]")
    edge(-1, "jmp", first + 3)
    return dict(capacity_check=ins[first - 3].address, grow=ins[allocation].address,
                result_check=ins[allocation + 1].address, error=ins[error].address,
                markers=[ins[k].address for k in (first, second)],
                second_checks=[ins[k + 1].address for k in (first, second)],
                reserve=ins[fallback].address, append=ins[first + 4].address)


def bindings(t, part, fields, src, refs):
    require(list(refs) == [r["offset"] for r in fields], "external operand set")
    rows = []
    for r, (role, dest) in zip(fields, expected(part, False), strict=True):
        off = r["offset"]
        op, va = refs[off]
        data = isinstance(role, bytes)
        require((r["kind"], r["width"], r["addend"]) == (2 if data else 4, 4, -4)
                and src[off:off+4] == bytes(4), "writer RELA")
        require(va == dest and op.mnemonic == ("lea" if data else "call"), "wrong endpoint")
        if data:
            require(r["literal"].encode() == role == t.read(dest, len(role)), "wrong literal")
        else:
            require(role + "17h" in r["symbol"], "wrong symbol")
        rows.append(dict(offset=off, role=role.decode() if data else role,
                         site=op.address, destination=dest))
    return rows


def controls(t, part, src, target, fields):
    addr = PARTITIONS[part][-2]
    masked = {r["offset"] + j for r in fields for j in range(4)}
    for i in range(len(target)):
        bad = bytearray(target)
        bad[i] ^= 1
        result = compare(src, bad, fields)
        require(result["relocation_qualified"] == (i in masked), "byte mutation")
        if i in masked:
            refs = operands(t.disassemble(addr, bytes(bad)), addr, addr + len(bad))
            try:
                bindings(t, part, fields, src, refs)
            except ValueError as err:
                require(str(err) == "wrong endpoint", "operand rejection")
            else:
                raise ValueError("redirected operand passed")
    for bad in (target[:-1], target + b"\0"):
        try:
            compare(src, bad, fields)
        except ValueError as err:
            require("extent" in str(err), "size rejection")
        else:
            raise ValueError("wrong size passed")
    return dict(fixed_flips=len(target) - len(masked), operand_flips=len(masked), wrong_sizes=2)


def measure(t, part, unit):
    start = PARTITIONS[part][-2]
    target = t.body(start)
    code = bytes.fromhex(unit["code"])
    fields = unit["relocations"]
    match = compare(code, target, fields)
    require(match["relocation_qualified"], "fixed differences")
    ops, refs = decode(t, start)
    rows = bindings(t, part, fields, code, refs)
    helpers = {}
    for r, b in zip(fields, rows, strict=True):
        role = b["role"]
        if r["kind"] == 4 and role not in helpers:
            helpers[role] = helper(t, part, unit, r["symbol"], role, b["destination"])
    spec = t.fdes[start]
    cie, fde = bytes.fromhex(unit["cie"]), bytearray.fromhex(unit["fde"])
    require(spec["lsda"] is None and cie == frame(t.read, spec["cie"]), "CIE or LSDA")
    require(fde[8:12] == bytes(4) and len(fde) == 80, "FDE size or PC")
    struct.pack_into("<Ii", fde, 4, spec["fde"] + 4 - spec["cie"], start - spec["fde"] - 8)
    require(fde == frame(t.read, spec["fde"]), "placed FDE")
    return dict(start=start, end=start + len(code), target_body_sha256=sha(target),
                source_body_sha256=sha(code), target=target.hex(), comparison=match,
                relocations=fields, bindings=rows, frame=spec, placed_fde=fde.hex(),
                callers=parents(t, part), enums=check_enums(t, part), helpers=helpers,
                growth=growth_path(part, ops, refs),
                controls=controls(t, part, code, target, fields))


def compiled_controls(t, units):
    rows = []
    for mode in ("marker", "literal", "plain", "plain-key"):
        part = int(mode != "plain-key")
        start = PARTITIONS[part][-2]
        unit = units[mode]
        src = bytes.fromhex(unit["code"])
        fields = unit["relocations"]
        cmp = compare(src, t.body(start), fields)
        diff = cmp["non_relocation_difference_offsets"]
        if mode == "literal":
            require(cmp["relocation_qualified"] and unit["code"] == units["base"]["code"],
                    "wrong r key must preserve instructions")
            try:
                bindings(t, part, fields, src, decode(t, start)[1])
            except ValueError as err:
                require(str(err) == "wrong literal", "literal rejection")
            else:
                raise ValueError("wrong r key passed")
        elif mode == "marker":
            require(len(diff) == 2 and all(t.body(start)[i] == 0xc3 and src[i] == 0xc2
                                           for i in diff), "false marker")
        else:
            off = 0x4ad if part else 0x4bc
            require(diff == [off, off + 4, off + 5] and
                    src[off:off+6] == bytes.fromhex("837c24100175"), "plain grow check")
        print(mode, "fixed differences", diff,
              "wrong literal rejected" if mode == "literal" else "rejected")
        rows.append(dict(name=mode, start=start, comparison=cmp))
    return rows


def peers(t, units):
    """Check all like-sized .text FDEs, including unrelated code."""
    result = {}
    for mode, wanted in (("base", [0x421f360, 0x54a8880]), ("key", [0x2414b20])):
        code = bytes.fromhex(units[mode]["code"])
        fields = units[mode]["relocations"]
        scores = {}
        for start, spec in sorted(t.fdes.items()):
            if spec["end"] - start != len(code) or t.section(start)["name"] != ".text":
                continue
            cmp = compare(code, t.body(start), fields)
            scores[hex(start)] = len(cmp["non_relocation_difference_offsets"])
        hits = [int(va, 16) for va, diff in scores.items() if not diff]
        require(hits == wanted, "unexpected additional match or missing writer")
        result[mode] = scores
        print(mode, "same-sized .text FDEs", len(scores), "qualified", list(map(hex, hits)))
    return result


def register(records):
    path = str(PACKET / "records.json")
    rows = []
    for i, row in enumerate(records):
        a = row["start"]
        name = "dynamic" if i == 0 else "constant"
        rows.append(dict(id=f"node115-abci-ust-borrowed-{a:x}", target="node115", component="abci",
                         label=f"Ust MessagePack borrowed row, {name} a key ({a:#x})",
                         source_kind="rustc 1.95.0 ThinLTO unplaced compiler section",
                         start=a, end=row["end"], target_body_sha256=row["target_body_sha256"],
                         boundary_basis="Complete #115 FDE and STT_FUNC, checked sequence, operands, CIE and FDE",
                         evidence=path,
                         source=dict(path=str(PACKET / "bodies.bin"), encoding="binary",
                                     offset=row["source_offset"], length=row["end"] - a,
                                     body_sha256=row["source_body_sha256"]),
                         relocations=dict(path=path, pointer=["records", i, "relocations"])))
    return dict(schema_version=1, windows=rows)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("builds", nargs="*", type=Path)
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    require(len(args.builds) in (0, 2) and (not args.save or args.builds), "two builds required")
    print("RE-009 #3923 ABCI borrowed Ust node115", SHA)
    t = Target()
    capture = HERE / "compiler.json"
    if args.builds:
        a, b = args.builds
        require(a.resolve() != b.resolve(), "independent outputs")
        first, second = extract(a), extract(b)
        require(signature(first) == signature(second), "build drift")
        if args.save:
            capture.write_bytes(dump(first))
        print("Two rebuilds agree on complete rows, CFI programs, helper code, literals and RELA shapes")
    units = json.loads(capture.read_bytes())
    if args.builds:
        require(signature(first) == signature(units), "saved capture drift")
    for mode in VARIANTS:
        require(sha(source(mode)) == units[mode]["source_sha256"], "source hash")
    records = []
    code = bytes.fromhex(units["key"]["code"]) + bytes.fromhex(units["base"]["code"])
    for n, mode in enumerate(("key", "base", "base")):
        r = measure(t, n, units[mode])
        r["source_offset"] = 0 if n == 0 else len(bytes.fromhex(units["key"]["code"]))
        records.append(r)
        c = r["comparison"]
        print(f'{r["start"]:#x}..{r["end"]:#x}', "raw", c["raw_equal_bytes"], "/", c["bytes"],
              "fixed", c["equal_non_relocation_bytes"], "/", c["non_relocation_bytes"],
              "RELA", len(r["relocations"]), "CIE and placed FDE agree")
        print("Rejected", r["controls"])
        print("Helpers source/target bytes", " ".join(
            f'{k}={v["source_bytes"]}/{v["target_bytes"]}' for k, v in r["helpers"].items()))
        print("Qualified helpers", " ".join(k for k, v in r["helpers"].items()
              if v["comparison"] and v["comparison"]["relocation_qualified"]))
    negative = compiled_controls(t, units)
    files = [PACKET / x for x in ("ust.rs", "growth.rs", "build.sh")]
    files += [BUFFERED / x for x in ("wire.rs", "cases.py", "verify_rows.py")]
    files += [HARNESS / x for x in ("Cargo.toml", "Cargo.lock")]
    for name in FILES:
        base = "src/node-runtime/vendor" if name.startswith("rmp-serde") else "src/node115-db/vendor"
        files.append(Path(base) / name)
    report = dict(node115=SHA, inputs={str(f): sha(f.read_bytes()) for f in files},
                  compiler_sha256=sha(capture.read_bytes()), records=records, controls=negative,
                  peer_fixed_differences=peers(t, units))
    for path, data in [(HERE / "records.json", dump(report)), (HERE / "bodies.bin", code),
                       (SHARD, dump(register(records)))]:
        if args.save:
            path.write_bytes(data)
        require(path.read_bytes() == data, path.name)
    print("Total", sum(r["comparison"]["bytes"] for r in records), "bytes,",
          sum(r["comparison"]["raw_equal_bytes"] for r in records), "raw equal,",
          sum(r["comparison"]["non_relocation_bytes"] for r in records), "fixed,",
          sum(len(r["relocations"]) for r in records), "PC-relative operands checked")


if __name__ == "__main__":
    main()
