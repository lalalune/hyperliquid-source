"""Static comparison of numeric-key JSON visitors against Linux node #115."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-008-alt-state-decoders"))
sys.path.insert(0, str(HERE.parent / "RE-001-node115-alt-l1map-insert"))
import census
import rebuild as insert

# VA, probe, caller, call site, value reader, builder, grow helper, row size.
ROWS = [
    (0x37337b0, "Maybe", 0x3c71180, 0x3c713b2, 0x3f4afe0, 0x3cbc260, 0x43bc2f0, 72),
    (0x37339d0, "Large", 0x3c75e50, 0x3c76082, 0x3f4a3c0, 0x3cbd370, 0x43bc4b0, 184),
    (0x3739290, "Triple", 0x3c80580, 0x3c807b2, 0x3f49700, 0x3cc4500, 0x43bbe20, 32),
    (0x3749060, "Six", 0x3c9dca0, 0x3c9ded2, 0x3f497c0, 0x3cc0590, 0x43bbe90, 56),
    (0x3764280, "Nine", 0x3c78ec0, 0x3c790f2, 0x3f4a240, 0x3cc46a0, 0x43bc0c0, 80),
]
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def digest(b):
    return hashlib.sha256(b).hexdigest()


def instances(directory):
    deps = directory / "x86_64-unknown-linux-gnu/release/deps"
    out = {}
    for path in sorted(deps.glob("number_rows-*.number_rows.*.rcgu.o")):
        obj = census.Obj(path)
        for fn in obj.funcs:
            if "MapKey" in fn[0] and "deserialize_u64" in fn[0]:
                key_length = len(fn[1])
                if not ("key" not in out):
                    raise AssertionError()
                out["key"] = key_length
            if "10MapVisitor" not in fn[0] or "visit_map" not in fn[0]:
                continue
            name, = census.demangle([fn[0]])
            model = re.search(r"Key<number_rows::(\w+)>", name)[1]
            if not (model not in out):
                raise AssertionError()
            table, = [s.data() for s in obj.sections if s.name == ".gcc_except_table." + fn[0]]
            out[model] = obj, fn, name, table
    return out


def bindings(target, a, code, rel, names, expected):
    resolved = []
    for r, name in zip(rel, names, strict=True):
        if not (r["type"] in (2, 4, 9) and r["addend"] == -4):
            raise AssertionError()
        pos = r["offset"]
        dest = a + pos + 4 + struct.unpack_from("<i", code, pos)[0]
        role, = [label for label in expected if label in name]
        value = dest
        if r["type"] == 9:
            value = target.relative.get(dest, target.imports.get(dest))
        if not (value == expected[role]):
            raise AssertionError((name, hex(dest), value))
        if role == "_Unwind_Resume":
            if not (target.plt_import(value) == name):
                raise AssertionError()
        elif role != "anon." and role != "memcpy":
            if not (value in target.fdes):
                raise AssertionError()
        resolved.append(dict(name=role if role == "anon." else name, dest=hex(dest),
                             resolved=hex(value) if isinstance(value, int) else value))
    if not (len(rel) == len(expected) + 1):
        raise AssertionError()
    if not (all(any(role in name for name in names) for role in expected)):
        raise AssertionError()
    return resolved


def compare(t, target, directory):
    built = instances(directory)
    pool, windows = bytearray(), []
    for a, model, caller, site, value, builder, grow, stride in ROWS:
        obj, fn, name, table = built.pop(model)
        body, code = fn[1], target.body(a)
        if not (len(body) == len(code) == t.fde[a] - a):
            raise AssertionError()
        f = target.fdes[a]
        if not (table and f["lsda"] and target.read(f["lsda"], len(table)) == table):
            raise AssertionError()
        if not ((site, 5, "call", hex(a)) in MD.disasm_lite(target.body(caller), caller)):
            raise AssertionError()
        ins = [(m, op) for _, _, m, op in MD.disasm_lite(target.body(grow), grow)]
        if not (("mov", "r9d, " + hex(stride)) in ins and ("mov", "r8d, 8") in ins):
            raise AssertionError()
        expected = {"has_next_key": 0x3f479f0, "deserialize_u64": 0x3f4ca70,
                    "next_value_seed": value, "grow_one": grow, "_rjem_sdallocx": 0x635de30,
                    "small_map::build": builder, "anon.": 0x79dce8, "::custom": 0x46f3240,
                    "_Unwind_Resume": 0x63f0a50}
        if model == "Large":
            expected["memcpy"] = "memcpy"
            if not ((0x3733a4a, 2, "call", "rbx") in MD.disasm_lite(code, a)):
                raise AssertionError()
        _, bad, data = census.operand_check(t, obj, fn, a)
        if not (not bad and data == [b"duplicate key"]):
            raise AssertionError()
        rel = census.rows_for(fn)
        names = census.demangle([r.pop("symbol") for r in rel])
        bound = bindings(target, a, code, rel, names, expected)
        result = census.byte_progress.compare(body, code, rel)
        if not (result["relocation_qualified"] and not result["raw_equal"]):
            raise AssertionError()
        changed = bytearray(code)
        changed[rel[0]["offset"]] ^= 1
        if not (census.byte_progress.compare(body, changed, rel)["relocation_qualified"]):
            raise AssertionError()
        try:
            bindings(target, a, changed, rel, names, expected)
        except AssertionError:
            pass
        else:
            raise ValueError("accepted changed symbol destination")
        windows.append(dict(start=a, end=f["end"], fde=f["fde"], lsda=f["lsda"],
                            exception_table=table.hex(), caller=hex(caller), site=hex(site),
                            component="foundation", dependency=None, offset=len(pool),
                            symbol="JSON map [layout stand-ins] " + name, stride=stride,
                            target_body_sha256=digest(code), body_sha256=digest(body),
                            relocations=rel, bindings=bound, **result))
        pool.extend(body)
        print(hex(a), model, len(body), result["raw_equal_bytes"], result["equal_non_relocation_bytes"])
    if not (len({w["body_sha256"] for w in windows}) == len(ROWS)):
        raise AssertionError()
    if not (len(built["Pair"][1][1]) == 436 and len(target.body(0x375be10)) == 437):
        raise AssertionError()
    if not (built["key"] == 175 and len(target.body(0x3f4ca70)) == 184):
        raise AssertionError()
    wide = built["Wide"][1]
    rejected = census.byte_progress.compare(wide[1], target.body(0x37339d0), census.rows_for(wide))
    if not (len(rejected["non_relocation_difference_offsets"]) == 9):
        raise AssertionError()
    print("rejected Pair 436/437, key 175/184, Wide non-relocation diffs",
          rejected["non_relocation_difference_offsets"])
    # Main already owns the other instances through the L1Map serde packet.
    # Keep their comparisons for cross-checking without registering them again.
    controls = []
    original, pool = pool, bytearray()
    for row in windows:
        start = row.pop('offset')
        code = original[start:start + row['end'] - row['start']]
        if row['start'] in (0x3749060,):
            row['offset'] = len(pool)
            pool.extend(code)
        else:
            row['compiled_hex'] = code.hex()
            controls.append(row)
    windows = [row for row in windows if 'offset' in row]
    print('registration', len(windows), len(pool), 'prior controls', len(controls))
    doc = dict(target_sha256=census.SHA, prior_controls=controls, windows_total=len(windows), bytes_total=len(pool),
               raw_equal_bytes=sum(w["raw_equal_bytes"] for w in windows), windows=windows)
    return bytes(pool), json.dumps(doc, indent=2).encode()+b"\n"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("dirs", nargs=2, type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    if not (args.dirs[0].resolve() != args.dirs[1].resolve()):
        raise AssertionError()
    t, target = census.Target(), insert.Target()
    print("node115", digest(t.raw))
    first, second = [compare(t, target, d) for d in args.dirs]
    if not (first == second):
        raise AssertionError()
    for file, data in zip(("bodies.bin", "census.json"), first):
        if args.write:
            (HERE / file).write_bytes(data)
        if not ((HERE / file).read_bytes() == data):
            raise AssertionError()
        print(file, digest(data))
    census.HERE = HERE
    doc = census.verify()
    print("verified", doc["windows_total"], doc["bytes_total"], doc["raw_equal_bytes"],
          "two builds, LSDA, xrefs, imports, opcode and masked operand controls")


if __name__ == "__main__":
    main()
