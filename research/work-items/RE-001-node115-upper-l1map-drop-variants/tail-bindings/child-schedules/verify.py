"""Adapted from 0xQueenQ's #11320 (78d03a5d28), limited to untouched compiler objects.

Replay from repository root with the #115 FDE index and Rust 1.95.0."""
import csv
import hashlib
import json
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import tempfile

import capstone

sys.path.insert(0, "tools")
from byte_progress import compare
from elf_index import sections

EXPECTED_OFFLINE_LOG_EXACT = ['node115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'Location /rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/alloc/src/collections/btree/navigate.rs 95 600 48', 'start bytes swap_offsets cgu1_raw cgu2_raw cgu1_outside cgu2_outside field_offsets', '0x246e590 849 67,270,500 807 825 807 825 51,694,785,828,835,841', '0x246fde0 845 67,270,500 803 821 803 821 51,690,781,824,831,837', '0x2470760 849 67,270,500 808 826 807 825 51,694,785,828,835,841', '0x2470e10 849 67,270,500 807 825 807 825 51,694,785,828,835,841', '0x2471a30 849 67,270,500 807 825 807 825 51,694,785,828,835,841', '0x24726c0 845 67,270,500 803 821 803 821 51,690,781,824,831,837', '0x2473980 829 67,270,484 787 805 787 805 51,674,765,808,815,821', '0x2474870 845 67,270,500 803 821 803 821 51,690,781,824,831,837', '0x2474d20 845 67,270,500 803 821 803 821 51,690,781,824,831,837', '0x2476790 845 67,270,500 803 821 803 821 51,690,781,824,831,837', '0x2477960 845 67,270,500 803 821 803 821 51,690,781,824,831,837', 'CGU 1 f6dafbdf6d22ab386b3d416f58f7e527f88b6cbbf5f72fb9b571773b2416517e bytes raw outside equal_outside fields 9295 8834 9031 8833 264', 'CGU 2 45de4b72704597da0a52afa08c9b77743b54ad645803e337a026bee090618182 bytes raw outside equal_outside fields 9295 9032 9031 9031 264', 'Controls: 11 previous mismatches, 11 changed opcodes, 66 changed field bytes']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')


here = Path(__file__).resolve().parent.relative_to(Path.cwd())
extract = runpy.run_path(str(here.parents[1] / "build.py"))["obj_functions"]
decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def check(ok, detail):
    if not ok:
        raise ValueError(detail)


def location(obj, name):
    # Follow the Rust Location's R_X86_64_64 pointer through the ET_REL symtab.
    sec = list(sections(obj))

    def data(s):
        return obj[s["offset"]:s["offset"] + s["size"]]

    def named(n):
        s, = [s for s in sec if s["name"] == n]
        return data(s)

    record = named(name)
    check(struct.unpack("<QQII", record) == (0, 95, 600, 48), name)
    pos, info, add = struct.unpack("<QQq", named(".rela" + name))
    check(pos == 0 and info & 0xffffffff == 1, name)
    idx, offset = struct.unpack_from("<HQ", named(".symtab"), (info >> 32)*24 + 6)
    path = data(sec[idx])[offset+add:offset+add+95]
    check(path.endswith(b"/alloc/src/collections/btree/navigate.rs"), path)
    return path, record[8:]


def build(units):
    funcs = {}
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run(["rustc", "+1.95.0", "--target", "x86_64-unknown-linux-gnu",
                        "--edition=2021", "--crate-type", "staticlib", "--emit=obj",
                        "-C", "opt-level=3", "-C", "overflow-checks=true", "-C", "lto=thin",
                        "-C", f"codegen-units={units}", "-C", "save-temps", "--out-dir", tmp,
                        str(paired / "probe.rs")], check=True)
        for obj in Path(tmp).glob("probe.probe.*.rcgu.o"):
            for name, (code, rel) in extract(obj, "drop_in_place.*BTreeMap").items():
                check(name not in funcs and len(rel) == 6, name)
                check([r["kind"] for r in rel] == [9]*4 + [2, 9], name)
                check(all(r["addend"] == -4 and r["width"] == 4 and
                          code[r["offset"]:r["offset"]+4] == bytes(4) for r in rel), name)
                check(all(r["symbol"] == "_rjem_sdallocx" for r in rel[:4])
                      and rel[-1]["symbol"].endswith("6option13unwrap_failed"), name)
                funcs[name] = code, rel, location(obj.read_bytes(), rel[4]["symbol"])
    return funcs


def order(a, b):
    old, new = [list(decoder.disasm(body, 0)) for body in (a, b)]
    check(len(old) == len(new) and sum(i.size for i in old) == len(a)
          and sum(i.size for i in new) == len(b), "partial decode")
    pairs = []
    i = 0
    while i < len(old):
        x, y = old[i], new[i]
        check(x.address == y.address, i)
        if x.bytes == y.bytes:
            i += 1
            continue
        check(i+1 < len(old) and old[i+1].bytes == y.bytes and new[i+1].bytes == x.bytes, i)
        pairs.append((x.address, x.mnemonic, x.op_str, y.mnemonic, y.op_str))
        i += 2
    mov = ("mov", "eax, 0", "mov", "rdi, rbx")
    check([p[1:] for p in pairs] == [mov, ("xor", "r13d, r13d", "xor", "eax, eax"), mov], pairs)
    return ",".join(str(p[0]) for p in pairs)


paired = here.parent / "paired-objects"
BUNDLES = {
    1: "f6dafbdf6d22ab386b3d416f58f7e527f88b6cbbf5f72fb9b571773b2416517e",
    2: "45de4b72704597da0a52afa08c9b77743b54ad645803e337a026bee090618182",
}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def pinned(file, digest):
    data = Path(file).read_bytes()
    check(sha(data) == digest, file)
    return data


def inputs():
    pinned(paired / "probe.rs", "c9aea99623de3b8e6940a04d512ee8b242d30fae186349708c3f0958c41f1c6b")
    previous = json.loads(pinned(
        paired / "records.json", "8265f3df02c925804b5d684d2951c0c6d667f579925edd4d3706dae99bf2a92e"))
    check(len(previous["records"]) == 16, "wrapper count")
    layouts = {}
    for r in previous["records"]:
        child = {k: r[k] for k in ("child_symbol", "child_sha256", "target_child_sha256",
                                    "child_relocations", "child_non_relocation_differences")}
        check(layouts.setdefault(r["tail"], child) == child, "conflicting child references")
    check(len(layouts) == 11, "child count")
    return previous["target_sha256"], layouts


def controls(source, target, rel):
    # A flipped opcode must be visible outside the relocation fields.
    check(not compare(bytes([source[0] ^ 1]) + source[1:], target, rel)["relocation_qualified"],
          "opcode change")
    # A mask alone cannot detect altered field bytes. Check the full raw record too.
    for r in rel:
        corrupt = bytearray(source)
        corrupt[r["offset"]] ^= 1
        check(compare(corrupt, target, rel)["relocation_qualified"] and
              sha(corrupt) != sha(source) and corrupt != target, "field corruption")


def replay():
    digest, layouts = inputs()
    check(digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301", "node #115")
    one, two = build(1), build(2)
    names = {r["child_symbol"] for r in layouts.values()}
    check(len(names) == 11 and names == one.keys() == two.keys(), "compiler symbols")
    (path, fields), = {v[2] for v in [*one.values(), *two.values()]}
    print("node115", digest)
    print("Location", path.decode(), *struct.unpack("<QII", fields))

    elf = pinned("artifacts/node/115/hl-node", digest)
    index = pinned("work/index/node-115-fde.tsv",
                   "bb2dc2ed0f9871d854460d4ea04b8b9c8a7512b91e5b5dd5ee319f20ef566447")
    ends = {int(r["start_va"], 16): int(r["end_va"], 16)
            for r in csv.DictReader(index.decode().splitlines(), delimiter="\t") if r["section"] == ".text"}
    text, = [s for s in sections(elf) if s["name"] == ".text"]
    print("start bytes swap_offsets cgu1_raw cgu2_raw cgu1_outside cgu2_outside field_offsets")
    records = []
    bundles = {1: bytearray(), 2: bytearray()}
    for start, prior in sorted(layouts.items()):
        symbol = prior["child_symbol"]
        old, before, _ = one[symbol]
        code, rel, _ = two[symbol]
        swaps = order(old, code)
        check(swaps == ("67,270,484" if start == 0x2473980 else "67,270,500"), symbol)
        check(sha(old) == prior["child_sha256"] and before == prior["child_relocations"], symbol)
        check([r["offset"] for r in before] == [r["offset"] for r in rel], symbol)
        offset = start - text["address"]
        check(ends[start] - start == len(code) == len(old) and
              0 <= offset <= text["size"] - len(code), hex(start))
        pos = text["offset"] + offset
        target = elf[pos:pos + len(code)]
        check(sha(target) == prior["target_child_sha256"], hex(start))
        row = dict(start=start, end=ends[start], symbol=symbol, target_sha256=sha(target))
        for n, source, fields in [(1, old, before), (2, code, rel)]:
            stats = compare(source, target, fields)
            check(not stats["raw_equal"] and stats["relocation_qualified"] == (n == 2), symbol)
            row[f"cgu{n}"] = dict(offset=len(bundles[n]), sha256=sha(source),
                                  relocations=fields, comparison=stats)
            bundles[n].extend(source)
        differences = row["cgu1"]["comparison"]["non_relocation_difference_offsets"]
        check(len(differences) == 18 and differences == prior["child_non_relocation_differences"], symbol)
        controls(code, target, rel)
        records.append(row)
        print(hex(start), len(code), swaps,
              *(row[f"cgu{n}"]["comparison"][metric]
                for metric in ["raw_equal_bytes", "equal_non_relocation_bytes"] for n in [1, 2]),
              ",".join(str(r["offset"]) for r in rel))

    # These are concatenations of object code with every relocation still zero.
    files = {"records.json": (json.dumps(records, indent=2) + "\n").encode()}
    for n in [1, 2]:
        blob = bytes(bundles[n])
        check(sha(blob) == BUNDLES[n], f"CGU {n} compiler bytes")
        files[f"cgu{n}.bin"] = blob
        counts = [sum(r[f"cgu{n}"]["comparison"][key] for r in records)
                  for key in ("bytes", "raw_equal_bytes", "non_relocation_bytes",
                              "equal_non_relocation_bytes", "relocation_bytes")]
        print("CGU", n, sha(blob), "bytes raw outside equal_outside fields", *counts)
    print("Controls: 11 previous mismatches, 11 changed opcodes, 66 changed field bytes")
    return files


if __name__ == "__main__":
    check(sys.argv[1:] in ([], ["--emit"]), "expected optional --emit")
    for filename, data in replay().items():
        path = here / filename
        if sys.argv[1:]:
            path.write_bytes(data)
        else:
            check(path.read_bytes() == data, filename)
