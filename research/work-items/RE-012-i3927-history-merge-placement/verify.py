# SPDX-License-Identifier: MIT
"""RE-012 #3927. Static compiler, relocation and ownership comparison for NV histories."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import runpy
import struct
from tempfile import TemporaryDirectory


MANIFEST_EXTERNAL = frozenset(set())


def manifest_entries(text, external=frozenset()):
    """Parse MANIFEST.sha256 lines into {name: digest}, refusing a
    duplicate name, a malformed line, or a name escaping the packet
    other than an explicitly pinned external entry."""
    entries = {}
    for line in text.splitlines():
        if not line.strip() or line.strip().startswith('#'):
            continue
        digest, sep, name = line.partition('  ')
        if not sep or len(digest) != 64 or not name:
            raise ValueError(f'malformed MANIFEST line: {line!r}')
        if (name.startswith('/') or '..' in name.split('/')) and name not in external:
            raise ValueError(f'MANIFEST name escapes the packet: {name!r}')
        if name in entries:
            raise ValueError(f'duplicate MANIFEST entry: {name!r}')
        entries[name] = digest
    return entries


def check_manifest():
    from hashlib import sha256
    here = Path(__file__).resolve().parent
    entries = manifest_entries((here / 'MANIFEST.sha256').read_text(),
                               MANIFEST_EXTERNAL)
    files = {p.relative_to(here).as_posix() for p in here.rglob('*')
             if p.is_file() and p.name != 'MANIFEST.sha256'
             and '__pycache__' not in p.parts}
    if set(entries) - MANIFEST_EXTERNAL != files:
        raise ValueError('manifest packet files')
    if set(entries) & MANIFEST_EXTERNAL != MANIFEST_EXTERNAL:
        raise ValueError('manifest external files')
    for name, digest in entries.items():
        if sha256((here / name).resolve().read_bytes()).hexdigest() != digest:
            raise ValueError(f'manifest hash {name}')

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
H = runpy.run_path(str(HERE.parent / "RE-012-i3927-history-merge-model/verify.py"))
C = runpy.run_path(str(HERE / "compiler.py"))
W = runpy.run_path(str(HERE.parent / "RE-012-i3927-thread-closure-tables/witness.py"))
import unwind_compare_115 as U
from unwind_compare_115 import require

STARTS = H["ORIGINAL"]
CALLERS = {0x2cbfd10: (0x27b, 0x295), 0x2e098e0: (0x3cb, 0x3ea), 0x5a820d0: (0x30a, 0x31d)}
SHARD = ROOT / "research/byte-windows/node-runtime-nv-history-merges.json"


def context(image):
    for base, offsets in CALLERS.items():
        for off, dest in zip(offsets, STARTS):
            site = base + off
            opcode, displacement = struct.unpack("<Bi", image.body(site, 5))
            require(site+5 <= image.fdes[base]["end"] and opcode == 0xe8
                    and site+5+displacement == dest, "history caller")
    resume = H["COMMON"]["_Unwind_Resume"]
    pos = image._offset(".plt", resume)
    require(image.data[pos:pos+2] == b"\xff\x25", "resume PLT jump")
    slot = resume + 6 + struct.unpack_from("<i", image.data, pos+2)[0]
    rel = image.secs[".rela.plt"]
    rows = image.data[rel["offset"]:rel["offset"]+rel["size"]]
    info, = [i for a, i, add in struct.iter_unpack("<QQq", rows) if a == slot and not add]
    syms = list(image._symtab(".dynsym", ".dynstr"))
    require(info & 0xffffffff == 7 and syms[info >> 32][0] == "_Unwind_Resume", "resume import")
    return slot


def place(image, r, unwind):
    start = int(r["start"], 16)
    raw = bytes.fromhex(r["raw"])
    size = image.fdes[start]["end"] - start
    require(len(raw) == size == r["length"], "merge extent")
    target = image.body(start, size)
    require(unwind == W["unwind"](image.frame(start)), "merge unwind")
    require([ref[:3] for ref in r["references"]] == r["target_fields"], "ordered bindings")
    output, seen = bytearray(raw), set()
    for off, kind, addr, symbol in r["references"]:
        field = set(range(off, off+4))
        require(not seen.intersection(field) and raw[off:off+4] == bytes(4), "empty field")
        seen.update(field)
        if kind == 4:
            require(addr in image.fdes or (symbol == "_Unwind_Resume" and addr == 0x63f0a50),
                    "function start")
        elif kind == 9:
            require(image.slots[addr] in [hex(dest) for slot, dest in H["GOT"].values() if addr == slot],
                    "dynamic slot")
        else:
            require(kind == 2, "reference type")
        # All addends checked by H.compare before placement.
        struct.pack_into("<i", output, off, addr - (start + off + 4))
    require(output == target, "placed history merge")
    return bytes(output), dict(unwind=unwind, fixed_equal=size-len(seen),
                               raw_differences=[i for i in range(size) if raw[i] != target[i]])


def replay(image, models):
    target, rust, outcomes = H["check_pair"](image, models)
    prior = json.loads((H["HERE"] / "records.json").read_bytes())
    require(len(outcomes) == 90 and H["fingerprint"](outcomes) == prior["worker_sha256"], "worker digest")
    counts = {}
    for rows, fn, n in (("trees", "nested", 4), ("empty", "zero", 3)):
        counts[rows] = len(prior[rows])
        for row in prior[rows]:
            args = row[:n]
            a, b = H[fn](target, *args), H[fn](rust, *args)
            require(a == b and H["fingerprint"](a) == row[-1], f"{fn} {args}")
    require(counts == {"trees": 12, "empty": 6}, "direct schedules")
    require(not rust.seen.intersection(STARTS) and set(H["MODEL"]) <= rust.seen, "redirected calls")
    spans = []
    for i, base in enumerate(STARTS):
        size = image.exact_fde(base)[1]-base
        observed = H["coverage"](target, base, size)
        require(observed == H["coverage"](rust, H["MODEL"][i], size), "different paths")
        spans.append(observed)
    return dict(worker_cases=len(outcomes), **counts, worker_sha256=prior["worker_sha256"], coverage=spans)


def compare(full):
    image, sim = U.load_target(), H["x"].load_image()
    with TemporaryDirectory() as tmp:
        objects, ir = C["rebuild"](Path(tmp))
    objects = [U.Object(blob) for blob in objects]
    rows, models = H["compare"](sim, objects)
    frames = {}
    for obj in objects:
        for names, idx, begin, size in obj.functions():
            if "History$LT$V$GT$6extend" in names[0]:
                require(begin == 0 and size not in frames, "unique compiler root")
                frames[size] = W["unwind"](obj.frame(idx, begin))
    code = b""
    for i, row in enumerate(rows):
        require(row["start"] == hex(STARTS[i]), "history order")
        output, binding = place(image, row, frames[row["length"]])
        row["model_placed_sha256"] = row.pop("placed_sha256")
        row["placed_sha256"] = sha256(output).hexdigest()
        row.update(binding, offset=len(code),
                   fields=[dict(offset=pos, kind=kind, addend=-4, address=addr, symbol=symbol)
                           for pos, kind, addr, symbol in row["references"]])
        code += output
    record = dict(target_sha256=U.SHA256, rustc=C["RUSTC"], llc=C["LLC"], ir=ir,
                  calls={hex(base): [hex(base+off) for off in pair] for base, pair in CALLERS.items()},
                  resume_slot=hex(context(image)), sources={str(p.relative_to(ROOT)): sha256(p.read_bytes()).hexdigest()
                  for p in (HERE/"model.rs", C["MAP"], HERE/"compiler.py", H["HERE"]/"verify.py")}, records=rows)
    if full:
        record["schedules"] = replay(sim, models)
    return code, record


def windows(record):
    rows = []
    for name, row in zip(("jail", "stake"), record["records"]):
        start, size = int(row["start"], 16), row["length"]
        rows.append(dict(id=f"node115-nv-history-{name}-{start:x}", component="node-runtime",
                         target="node115", start=start, end=start+size,
                         label=f"Shared {name} history merge and 30-round trim ({start:#x})",
                         source_kind="Rust 1.95.0 and LLVM IR value and lifetime adjustments, placed RELA fields",
                         boundary_basis="Complete FDE, three direct callers, exact normalized unwind and ordered bindings",
                         target_body_sha256=row["sha256"], evidence=str((HERE/"records.json").relative_to(ROOT)),
                         source=dict(path=str((HERE/"placed.bin").relative_to(ROOT)), encoding="binary",
                                     offset=row["offset"], length=size, body_sha256=row["sha256"])))
    return dict(schema_version=1, windows=rows)


def main():
    check_manifest()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    code, record = compare(True)
    for path, data in ((HERE/"placed.bin", code), (HERE/"records.json", record), (SHARD, windows(record))):
        if isinstance(data, dict):
            data = (json.dumps(data, indent=2)+"\n").encode()
        if args.write:
            path.write_bytes(data)
        require(path.read_bytes() == data, path.name)
    print("Linux x86-64 node #115", record["target_sha256"])
    for row in record["records"]:
        print(row["start"], row["raw_equal_offsets"], "raw equal,", row["fixed_equal"],
              "fixed equal,", len(row["references"]), "references,", row["length"], "placed equal, unwind equal")
    print(record["schedules"])


if __name__ == "__main__":
    main()
