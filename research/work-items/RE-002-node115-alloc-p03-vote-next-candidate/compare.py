#!/usr/bin/env python3
"""Compare the rebuilt DedupSortedIter::next (vote action rows) with node 115 0x26707f0 and 0x364fda0.

Static only: the probe is compiled, never run, and the node is read as bytes. Run from the repository root.
  (no flag)     compare the stored candidate.bin with the node under the stored relocation fields; check records.json
  --build DIR   compile probe/pr with cargo +1.95.0 into DIR (-Csave-temps) and compare that body instead
  --write       with --build: refresh candidate.bin and records.json
  --show        also decode the differing instructions (needs capstone)
"""
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ITEM = HERE.relative_to(ROOT).as_posix()
sys.path.insert(0, str(HERE.parent / "RE-002-node115-std-census"))
from census import object_functions  # noqa: E402

NODE = ROOT / "artifacts/node/115/hl-node"
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SIZE = 7036
ADDRESSES = (0x26707F0, 0x364FDA0)
CALLERS = {0x26707F0: 0x1CF7452, 0x364FDA0: 0x356F382}
SYMBOL = "DedupSortedIter"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def node_reader():
    blob = NODE.read_bytes()
    if sha(blob) != TARGET:
        raise SystemExit("artifacts/node/115/hl-node is not node 115")
    shoff, = struct.unpack_from("<Q", blob, 40)
    entsize, count = struct.unpack_from("<HH", blob, 58)
    secs = [struct.unpack_from("<IIQQQQ", blob, shoff + i * entsize) for i in range(count)]

    def read(address, size):
        for _, kind, _, addr, offset, length in secs:
            if kind == 1 and addr <= address and address + size <= addr + length:
                return blob[offset + address - addr:offset + address - addr + size]
        raise SystemExit("address %x is not in a PROGBITS section" % address)
    return read, blob


def direct_call(blob_read, site, destination):
    code = blob_read(site, 5)
    return code[0] == 0xE8 and site + 5 + struct.unpack_from("<i", code, 1)[0] == destination


def build(directory):
    subprocess.run(["cargo", "+1.95.0", "rustc", "--quiet", "--release", "--locked", "--offline", "--lib",
                    "--manifest-path", str(HERE / "probe/pr/Cargo.toml"), "--target-dir", str(directory), "--",
                    "-Csave-temps"], check=True, cwd=ROOT)
    found = []
    for path in sorted((Path(directory) / "release/deps").glob("vga_probe.*.rcgu.o")):
        obj = path.read_bytes()
        if obj[:4] != b"\x7fELF":
            continue
        for symbols, body, relocs in object_functions(obj):
            if any(SYMBOL in s and "4next" in s for s in symbols) and len(body) == SIZE:
                found.append((body, sorted((o, t, a) for o, t, a in relocs)))
    if len(found) != 1:
        raise SystemExit("expected one rebuilt %d-byte DedupSortedIter::next, found %d" % (SIZE, len(found)))
    return found[0]


def compare(body, relocs, read):
    mask = set()
    for offset, _, _ in relocs:
        mask.update(range(offset, offset + 4))
    rows = []
    for start in ADDRESSES:
        target = read(start, SIZE)
        differ = [i for i in range(SIZE) if i not in mask and body[i] != target[i]]
        ranges = []
        for i in differ:
            if ranges and i <= ranges[-1][1] + 8:
                ranges[-1][1] = i
            else:
                ranges.append([i, i])
        rows.append({"start": start, "end": start + SIZE, "source_offset": 0, "source_body_sha256": sha(body),
                     "target_body_sha256": sha(target), "raw_equal_bytes": sum(a == b for a, b in zip(body, target)),
                     "bytes_outside_relocations": SIZE - len(mask), "bytes_differing_outside_relocations": len(differ),
                     "relocation_qualified": not differ, "differing_ranges": ["0x%x-0x%x" % (a, b + 1) for a, b in ranges],
                     "caller_site": "0x%x" % CALLERS[start],
                     "relocations": [{"offset": o, "type": t, "addend": a} for o, t, a in relocs]})
    return rows


def show(body, read):
    from capstone import CS_ARCH_X86, CS_MODE_64, CS_OPT_SYNTAX_INTEL, Cs
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.syntax = CS_OPT_SYNTAX_INTEL
    for start in ADDRESSES:
        mine, node = list(md.disasm(body, 0)), list(md.disasm(read(start, SIZE), 0))
        pairs = [(a, b) for a, b in zip(mine, node) if a.mnemonic != b.mnemonic or (a.op_str != b.op_str
                 and not (a.mnemonic == "call" or a.mnemonic.startswith("j") or "rip" in a.op_str))]
        print("0x%x: %d of %d instructions differ outside branch, call and rip-relative operands" % (start, len(pairs), len(mine)))
        for a, b in pairs:
            print("  +0x%x  rebuilt: %s %s  |  node: %s %s" % (a.address, a.mnemonic, a.op_str, b.mnemonic, b.op_str))


def main():
    read, _ = node_reader()
    for start, site in CALLERS.items():
        if not direct_call(read, site, start):
            raise SystemExit("no direct call to 0x%x at 0x%x" % (start, site))
    stored = json.loads((HERE / "records.json").read_text(encoding="utf-8")) if (HERE / "records.json").exists() else None
    if "--build" in sys.argv:
        body, relocs = build(Path(sys.argv[sys.argv.index("--build") + 1]))
    else:
        body = (HERE / "candidate.bin").read_bytes()
        relocs = [(r["offset"], r["type"], r["addend"]) for r in stored["records"][0]["relocations"]]
    rows = compare(body, relocs, read)
    report = {"work_item": ITEM, "target_sha256": TARGET, "compiler": "rustc 1.95.0", "records": rows}
    if "--write" in sys.argv:
        (HERE / "candidate.bin").write_bytes(body)
        (HERE / "records.json").write_text(json.dumps(report, indent=1) + "\n", encoding="utf-8")
    elif stored is not None and stored != report:
        raise SystemExit("records.json does not match this comparison")
    for r in rows:
        print("0x%x %d bytes: raw equal %d, outside %d relocation fields %d of %d equal, differing ranges %s, called at %s"
              % (r["start"], SIZE, r["raw_equal_bytes"], len(r["relocations"]),
                 r["bytes_outside_relocations"] - r["bytes_differing_outside_relocations"], r["bytes_outside_relocations"],
                 " ".join(r["differing_ranges"]), r["caller_site"]))
    if "--show" in sys.argv:
        show(body, read)


if __name__ == "__main__":
    main()
