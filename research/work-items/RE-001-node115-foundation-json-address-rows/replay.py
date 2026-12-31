"""Compare separate SmallMap visitor instances to node #115. No binary execution."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import sys

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.parent / "RE-008-alt-state-decoders"))
import census
from fde_extents import eh_frame_records

# FDE -> value layout, parent FDE, call site, next_value_seed, builder, stride
ROWS = {
    0x3735900: ("Signature", 0x3c995c0, 0x3c997f2, 0x3f4bfc0, 0x3cb5d50, 96),
    0x373b0a0: ("Scalar", 0x3c73440, 0x3c73672, 0x3f4ada0, 0x3cc4bb0, 48),
    0x373b9c0: ("Triple", 0x3c8ac30, 0x3c8ae62, 0x3f4b8a0, 0x3cbcc00, 48),
    0x3745380: ("Retired", 0x3c7f090, 0x3c7f2c2, 0x3f48780, 0x3cb59f0, 56),
    0x3749720: ("Choice", 0x3ca0640, 0x3ca0872, 0x3f4aa00, 0x3cb72d0, 40),
    0x374f340: ("Schedule", 0x3c741e0, 0x3c74426, 0x3f4b160, 0x3cbc860, 48),
    0x37565f0: ("Quad", 0x3c94f20, 0x3c95166, 0x3f4bf00, 0x3cc41a0, 56),
    0x3757050: ("Pair", 0x3c7c6b0, 0x3c7c8e2, 0x3f4b7e0, 0x3cb2070, 40),
}
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
MD.detail = True


def sha(data):
    return hashlib.sha256(data).hexdigest()


def extract(directory):
    found = {}
    deps = directory / "x86_64-unknown-linux-gnu/release/deps"
    for path in sorted(deps.glob("address_rows-*.address_rows.*.rcgu.o")):
        obj = census.Obj(path)
        funcs = [f for f in obj.funcs if "visit_map" in f[0] and "10MapVisitor" in f[0]]
        for fn, name in zip(funcs, census.demangle([f[0] for f in funcs])):
            match = re.search(r"MapVisitor<address_rows::Address, address_rows::(\w+)>", name)
            if not match:
                continue
            model = match[1]
            assert model not in found and "MapAccess<serde_json::read::StrRead>" in name
            table, = [s.data() for s in obj.sections if s.name == ".gcc_except_table." + fn[0]]
            found[model] = obj, fn, name, table
    return found


def pc(data, start, offset):
    return start + offset + 4 + struct.unpack_from("<i", data, offset)[0]


def roles(t, a, data, rel, names, value, builder, stride):
    fields = {}
    for i in MD.disasm(data, a):
        if i.mnemonic == "call":
            assert i.imm_size == 4 or i.disp_size == 4
            fields[i.address + i.size - a - 4] = 4 if i.imm_size else 9
        elif i.disp_size and i.reg_name(i.operands[-1].mem.base) == "rip":
            fields[i.address - a + i.disp_offset] = 2
    assert fields == {r["offset"]: r["type"] for r in rel}
    growth = {40: 0x43bbc60, 48: 0x43bc3d0, 56: 0x43bbe90, 96: 0x43bbdb0}[stride]
    expected = {"has_next_key": 0x3f479f0, "MapKey": 0x421a240, "next_value_seed": value,
                "grow_one": growth, "_rjem_sdallocx": 0x635de30, "small_map::build": builder,
                "anon.": 0x79dce8, "::custom": 0x46f3240, "_Unwind_Resume": 0x63f0a50}
    bindings = []
    for r, name in zip(rel, names, strict=True):
        assert r["addend"] == -4
        role, = [k for k in expected if k in name]
        dest = pc(data, a, r["offset"])
        resolved = t.rel.get(dest) if r["type"] == 9 else dest
        assert resolved == expected[role], (hex(a), name, hex(dest), resolved)
        if role not in ("anon.", "_Unwind_Resume"):
            assert resolved in t.fde
        bindings.append(dict(symbol=role if role == "anon." else name,
                             operand=hex(dest), resolved=hex(resolved)))
    assert len(bindings) == 10 and all(any(k in b["symbol"] for b in bindings) for k in expected)
    instructions = list(MD.disasm_lite(t.read(growth, t.fde[growth]-growth), growth))
    assert [(m, op) for _, _, m, op in instructions if op.startswith(("r8d,", "r9d,"))] == [
        ("mov", "r8d, 8"), ("mov", f"r9d, {stride:#x}")]
    assert any(m == "call" and op == "0x43bd550" for _, _, m, op in instructions)
    return bindings


def rebuild(t, fdes, directory):
    instances = extract(directory)
    pool = bytearray()
    windows = []
    for a, (model, parent, site, value, builder, stride) in ROWS.items():
        obj, fn, name, table = instances.pop(model)
        body = fn[1]
        f = fdes[a]
        assert f["end"] == t.fde[a] == a + len(body)
        assert table and f["lsda"] and t.read(f["lsda"], len(table)) == table
        caller = t.read(parent, t.fde[parent]-parent)
        assert (site, 5, "call", hex(a)) in MD.disasm_lite(caller, parent)
        target = t.read(a, len(body))
        counts, bad, constants = census.operand_check(t, obj, fn, a)
        assert not bad and constants == [b"duplicate key"], (bad, constants)
        reloc = census.rows_for(fn)
        names = census.demangle([r.pop("symbol") for r in reloc])
        bindings = roles(t, a, target, reloc, names, value, builder, stride)
        result = census.byte_progress.compare(body, target, reloc)
        assert result["relocation_qualified"] and not result["raw_equal"]
        # A changed call operand survives the mask but must fail destination checks.
        corrupt = bytearray(target)
        corrupt[reloc[0]["offset"]] ^= 1
        assert census.byte_progress.compare(body, corrupt, reloc)["relocation_qualified"]
        try:
            roles(t, a, bytes(corrupt), reloc, names, value, builder, stride)
        except AssertionError:
            pass
        else:
            raise ValueError("accepted changed key check")
        try:
            census.byte_progress.compare(body[:-1], target, reloc)
        except ValueError:
            pass
        else:
            raise ValueError("accepted truncated body")
        windows.append(dict(start=a, end=f["end"], fde=f["fde"], lsda=f["lsda"],
                            exception_table=table.hex(), parent=hex(parent), site=hex(site),
                            caller_bytes=t.read(site, 5).hex(), stride=stride,
                            component="foundation", dependency=None, offset=len(pool),
                            body_sha256=sha(body), target_body_sha256=sha(target),
                            symbol="JSON SmallMap visitor [layout stand-ins] " + name,
                            relocations=reloc, bindings=bindings, **result))
        pool.extend(body)
        print(hex(a), model, len(body), result["raw_equal_bytes"], result["equal_non_relocation_bytes"], flush=True)
    # The one-word probe is a real failed candidate, kept out of the registry.
    stamp = len(instances["Stamp"][1][1])
    assert stamp != t.fde[0x373daa0] - 0x373daa0
    print("rejected Stamp", stamp, "vs", t.fde[0x373daa0] - 0x373daa0, flush=True)
    # Main already owns the other instances through p06-l1map-readers.
    # Keep their comparisons for cross-checking without registering them again.
    controls = []
    original, pool = pool, bytearray()
    for row in windows:
        start = row.pop('offset')
        code = original[start:start + row['end'] - row['start']]
        if row['start'] in (0x373b0a0, 0x3757050):
            row['offset'] = len(pool)
            pool.extend(code)
        else:
            row['compiled_hex'] = code.hex()
            controls.append(row)
    windows = [row for row in windows if 'offset' in row]
    print('registration', len(windows), len(pool), 'prior controls', len(controls), flush=True)
    doc = dict(target_sha256=census.SHA, prior_controls=controls, windows_total=len(windows), bytes_total=len(pool),
               raw_equal_bytes=sum(w["raw_equal_bytes"] for w in windows),
               unique_bodies=len({w["body_sha256"] for w in windows}), windows=windows)
    return bytes(pool), json.dumps(doc, indent=2).encode() + b"\n"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("builds", nargs=2, type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    assert args.builds[0].resolve() != args.builds[1].resolve()
    t = census.Target()
    print("node115", sha(t.raw), flush=True)
    fdes = {f["start"]: f for f in eh_frame_records(t.raw)[1]}
    stub = t.read(0x63f0a50, 6)
    assert stub[:2] == b"\xff\x25"
    with (ROOT/"artifacts/node/115/hl-node").open("rb") as file:
        elf = ELFFile(file)
        jmp = elf.get_section_by_name(".rela.plt")
        sym, = [elf.get_section(jmp["sh_link"]).get_symbol(r["r_info_sym"]).name
                for r in jmp.iter_relocations() if r["r_offset"] == pc(stub, 0x63f0a50, 2)]
        assert sym == "_Unwind_Resume"
    first, second = [rebuild(t, fdes, path) for path in args.builds]
    assert first == second
    for filename, data in zip(["bodies.bin", "census.json"], first):
        print(filename, sha(data), flush=True)
        if args.write:
            (HERE/filename).write_bytes(data)
        assert (HERE/filename).read_bytes() == data
    census.HERE = HERE
    doc = census.verify()
    print("verified", doc["windows_total"], doc["bytes_total"], doc["raw_equal_bytes"],
          "two builds, LSDA, caller, bindings, truncation, operand and opcode controls", flush=True)


if __name__ == "__main__":
    main()
