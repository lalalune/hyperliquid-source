#!/usr/bin/env python3
"""RE-008. Verify the numeric formatters and allocation failure chain on #115."""
import argparse
from collections import Counter
import json
from pathlib import Path
import struct
import subprocess
import tempfile

from verify_helpers import THIS, ROOT, SHA, Object, Target, MD, check, compare, sha, table

# Complete FDE start -> object, function selector, and the role of each
# operand in source section order. The role fixes both the destination
# and the expected type. Two equal templates have different callees.
BODIES = {
    0x141e251: ("alloc", "18handle_alloc_error", ["handler"]),
    0x150d0c0: ("pic", "5field17h", ["display", "plain", "write"]),
    0x24a6610: ("thin", "7decimal17h", ["decimal_pairs", "pad", "lower", "upper", "prefix", "pad"]),
    0x292c620: ("pic", "6digest17h", ["hex32", "alternate", "write"]),
    0x57d1260: ("pic", "6digest17h", ["hex32", "alternate", "write"]),
    0x57d1840: ("pic", "7message17h", ["kind"]),
    0x5bb77d0: ("pic", "LowerHex", ["hex20"]),
    0x5bb78a0: ("pic", "Display", ["ref20", "alternate", "write"]),
    0x5c827a0: ("std", "26___rust_alloc_error_handler", ["oom"]),
}
# SLOT -> resolved VA is checked using the actual .rela.dyn entry.
INDIRECT = {
    "handler": (0x64df6a8, 0x5c827a0, "26___rust_alloc_error_handler"),
    "oom": (0x64ec700, 0x5c9af00, "8rust_oom"),
    "display": (0x64e0b78, 0x5bb78a0, "Bytes$LT$20_usize$GT$$u20$as$u20$core..fmt..Display"),
    "kind": (0x64ebcd0, 0x581fd50, "messages..MsgKind"),
    "hex20": (0x64ec1a8, 0x5bb7fe0, "Bytes$LT$20_usize$GT$$u20$as$u20$core..fmt..LowerHex"),
    "write": (0x64df6f0, 0x1680500, "4core3fmt5write"),
    "pad": (0x64dfa00, 0x167e9d0, "9Formatter12pad_integral"),
}
DATA = {
    "plain": (0x43b857, b"\xc0\0"),
    "alternate": (0x9400d5, b"\xc1 \0\x80\x60\0"),
    "decimal_pairs": (0x46ea12, "".join(f"{i:02}" for i in range(100)).encode()),
    "lower": (0x455d40, b"0123456789abcdef"),
    "upper": (0x450b60, b"0123456789ABCDEF"),
    "prefix": (0x4790cd, b"0x"),
}


def sysroot(crate, token):
    directory = subprocess.check_output(["rustc", "+1.95.0", "--print", "target-libdir"], text=True)
    lib, = sorted(Path(directory.strip()).glob(f"lib{crate}-*.rlib"))
    for item in subprocess.check_output(["ar", "t", lib], text=True).splitlines():
        if item.endswith(".o"):
            data = subprocess.check_output(["ar", "p", lib, item])
            if token.encode() in data:
                obj = Object(data)
                if any(k == 2 and token in name and n == 19 for name, k, _, _, n in obj.syms):
                    return obj
    raise ValueError(token)


def build(temp):
    common = ["rustc", "+1.95.0", "--edition=2021", "-Copt-level=3", "-Ccodegen-units=1",
              "-Coverflow-checks=yes", str((THIS / "format.rs").relative_to(ROOT))]
    pic = temp / "fmt.o"
    subprocess.run(common + ["--crate-type=rlib", "-Crelocation-model=pic", "--emit=obj",
                             "-o", str(pic)], check=True, cwd=ROOT)
    subprocess.run(common + ["-Clto=thin", "-Csave-temps", "--out-dir", str(temp)],
                   check=True, cwd=ROOT)
    thin, = sorted(temp.glob("format.format.*.o"))
    core, = sorted(temp.glob("format.core-*.o"))
    return {"pic": Object(pic.read_bytes()), "thin": Object(thin.read_bytes()),
            "core": Object(core.read_bytes())}


def function(obj, va, token, size):
    if va != 0x5bb77d0:
        return obj.function(token, size)
    # A second nine-byte wrapper calls the u8 formatter. Its symbol and
    # code alone do not establish the concrete type of this call.
    pair, = [(name, i) for name, k, i, v, n in obj.syms
             if k == 2 and token in name and v == 0 and n == size == len(obj.body(i))
             and INDIRECT["hex20"][2] in next(obj.relocs(i))[3]]
    return pair


def binding(role, link, obj, core, target):
    off, typ, add, symbol, idx, value = link
    detail = dict(role=role, object_symbol=symbol)
    if role in DATA:
        dest, literal = DATA[role]
        check(typ == 2, role)
        if not idx:
            # Imported ThinLTO constants, including two offsets inside
            # .rodata.cst16. Resolve by symbol, not by scanning for bytes.
            (idx, value, n), = [(i, v, n) for name, k, i, v, n in core.syms
                                if name == symbol and k == 1]
            check(n == len(literal), role)
            obj = core
        check(obj.body(idx)[value:value+len(literal)] == literal and
              target.read(".rodata", dest, len(literal)) == literal, role)
        detail.update(literal_hex=literal.hex(), source_section=obj.names[idx], source_value=value)
    else:
        if role in INDIRECT:
            dest, resolved, token = INDIRECT[role]
            check(typ == 9 and token in symbol and target.relative[dest] == resolved, role)
            detail["relative"] = resolved
        else:
            check(typ == 2 and "LowerHex" in symbol and idx != 0, role)
            dest = resolved = {"hex32": 0x5bb77e0, "ref20": 0x5bb77d0}[role]
            if role == "ref20":
                check(INDIRECT["hex20"][2] in next(obj.relocs(idx))[3], role)
        code = target.body(resolved)
        detail["callee_sha256"] = sha(code)
        if role in ("hex20", "hex32"):
            ins = list(MD.disasm(code, resolved))
            if role == "hex20":
                check(sum(i.mnemonic == "call" for i in ins) == 21, "prefix and twenty bytes")
            else:
                check(any(i.mnemonic == "cmp" and i.op_str == "rbp, 0x20" for i in ins), role)
            refs = [i.address + i.size + i.disp for i in ins if "rip" in i.op_str]
            check(0x9400ac in refs and 0x459170 in refs and
                  target.read(".rodata", 0x9400ac, 2) == b"0x" and
                  target.read(".rodata", 0x459170, 8) == bytes.fromhex("c320000069020000"), role)
    return dict(destination=dest, **detail)


def compare_all(objects, target):
    results, bodies, offsets = [], bytearray(), {}
    for start, (mode, key, roles) in BODIES.items():
        dst = target.body(start)
        obj = objects[mode]
        symbol, idx = function(obj, start, key, len(dst))
        raw = obj.body(idx)
        sites, rel, fixed = [], [], bytearray(raw)
        for link, role in zip(obj.relocs(idx), roles, strict=True):
            offset, typ, add, *_ = link
            check(add == -4 and raw[offset:offset+4] == bytes(4), "source displacement")
            site = binding(role, link, obj, objects["core"], target)
            sites.append(site)
            rel.append(dict(offset=offset, type=typ, width=4, addend=add))
            struct.pack_into("<i", fixed, offset, site["destination"]+add-start-offset)
        diff = compare(raw, dst, rel)
        check(diff["relocation_qualified"] and fixed == dst, (hex(start), "rebuild"))
        for r in rel:
            bad = bytearray(fixed)
            bad[r["offset"]] ^= 1
            check(bad != dst and compare(bad, dst, rel)["relocation_qualified"], "masked field")
        check(not compare(bytes([raw[0]^1])+raw[1:], dst, rel)["relocation_qualified"], "opcode")
        digest = sha(raw)
        if digest not in offsets:
            offsets[digest] = len(bodies)
            bodies.extend(raw)
        results.append(dict(start=start, end=start+len(dst), name=key, mode=mode,
                            target_body_sha256=sha(dst), source_symbol=symbol,
                            source_offset=offsets[digest], source_body_sha256=digest,
                            comparison=diff, relocations=rel, sites=sites))
    return dict(target_sha256=SHA, records=results), bytes(bodies)


def inventory(target, results):
    direct = table("helpers.tsv")
    new = json.loads((THIS / "records.json").read_bytes())
    check(new["target_sha256"] == SHA, "serde cohort")
    covered = {r["start"]: r for r in new["records"]+results["records"]}
    check(len(covered) == 105, "reused range")
    dests = {r["address"]: r["fde"] for r in table("targets.tsv")}
    refs = [(dests[r["destination"]], r["pc"]) for r in table("operands.tsv")]
    lines = ["start\tlength\tsha256\tcomparison\tcaller_pcs"]
    counts, sizes = Counter(), Counter()
    for r in direct:
        va = int(r["start"], 16)
        digest, status = r["target_sha256"], r["comparison"]
        check(sha(target.body(va)) == digest and len(target.body(va)) == int(r["length"]), "extent")
        if va in covered:
            check(status == "unmapped" and digest == covered[va]["target_body_sha256"], "overlap")
            status = "format-or-alloc" if va in BODIES else "serde-or-sub"
        callers = [pc for name, pc in refs if name == r["start"]]
        check(callers, "orphan")
        counts[status] += 1
        sizes[status] += int(r["length"])
        lines.append("\t".join([r["start"], r["length"], digest, status, ",".join(callers)]))
    check(counts["format-or-alloc"] == 6 and counts["serde-or-sub"] == 96, counts)
    print("direct helpers", dict(counts), "bytes", dict(sizes))
    return ("\n".join(lines)+"\n").encode()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    target = Target()
    base = {key: sysroot(key, token) for key, token, _ in BODIES.values() if key in ("alloc", "std")}
    runs = []
    for _ in range(2):
        with tempfile.TemporaryDirectory(dir=ROOT / "work") as path:
            runs.append(compare_all({**base, **build(Path(path))}, target))
    check(runs[0] == runs[1], "different builds")
    doc, source = runs[0]
    rows = doc["records"]
    print(SHA, len(rows), "matches", sum(r["end"]-r["start"] for r in rows), "bytes",
          sum(len(r["sites"]) for r in rows), "relocations")
    for name, data in [("format.json", (json.dumps(doc, indent=2)+"\n").encode()),
                       ("format.bin", source), ("inventory.tsv", inventory(target, doc))]:
        if args.write:
            (THIS / name).write_bytes(data)
        check((THIS / name).read_bytes() == data, name)
        print(name, sha(data))
    print("PASS PIC and ThinLTO builds, two sysroot entries, symbol bindings, data and controls")


if __name__ == "__main__":
    main()
