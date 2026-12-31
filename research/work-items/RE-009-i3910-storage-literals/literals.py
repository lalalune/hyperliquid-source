"""Storage .rodata literal inputs reproduced by storage harness builds (issue 3910).

Method of RE-001-node115-rust-literal-rodata, restricted to registered storage consumers
and to the four storage harness builds made by build.sh.
"""
import argparse
from collections import Counter
import importlib.util
import json
import re
from pathlib import Path
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
_replay = HERE.with_name("RE-001-node115-rust-literal-rodata") / "replay.py"
sys.path.insert(0, str(_replay.parent.with_name("RE-001-node115-rust-dispatch-rodata")))
_spec = importlib.util.spec_from_file_location("storage_literal_inputs", _replay)
literal = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(literal)
bp, digest, require, scan, objects = literal.bp, literal.digest, literal.require, literal.scan, literal.objects
INDEX = literal.INDEX

REPORT = (HERE / "records.json").relative_to(ROOT).as_posix()
SOURCE = (HERE / "compiled.bin").relative_to(ROOT).as_posix()
SHARD = "research/data-windows/storage-literals.json"
BUILDS = {"dbcgu": "dbcgu/release/deps", "av": "av", "alw": "alw", "oo": "oo/target/release/deps"}
ORIGIN = {
    "a Display implementation returned an error unexpectedly": "rust-alloc",
    "no entry found for key": "rust-alloc",
    "called `Result::unwrap()` on an `Err` value": "rust-core",
    "Could not initialize database.": "vendored-crates",
}


def build_dbcgu(target):
    sys.path.insert(0, str(HERE.with_name("RE-009-node115-db-cgu-logic-byte-matches")))
    import verify
    compiled, version = verify.compile_thinlto_jemalloc(Path(target).resolve())
    print(version, len(compiled), "db-cgu text sections")


def rip_sites(cs, raw, f):
    sites = {}
    for i in cs.disasm(raw, f):
        if i.disp_size != 4 or i.disp_offset + 4 != i.size:
            continue
        if any(op.type == capstone.x86.X86_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP
               for op in i.operands):
            sites[i.address - f + i.disp_offset] = i
    return sites


def compare(out):
    node = scan.Node()
    wanted = literal.consumers(node, True)
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    taken = bytearray(len(node.data))
    for r in bp.load_registry(ROOT, INDEX)["data_windows"]:
        if r["section"] == ".rodata" and r["evidence"] != REPORT:
            taken[r["address"]:r["address"] + r["size"]] = b"\1" * r["size"]
    results = {}
    for k, sub in BUILDS.items():
        folder = out / sub
        require(folder.is_dir(), k)
        consumers = 0
        for obj in objects.load([folder]):
            for _, (symbol, _, _, sec, value, length) in obj.funcs:
                if value or length != obj.secs[sec][4]:
                    continue
                refs = literal.inputs(obj, sec)
                if not refs:
                    continue
                code = obj.body(sec)
                for f, owner, dep in wanted.get((length, code[0]), ()):
                    raw = node.read(f, length)
                    if owner != "storage" or not literal.matches(code, obj.rela(sec), raw):
                        continue
                    consumers += 1
                    sites = None
                    for off, pos, add, ro, align in refs:
                        a = f + off + struct.unpack_from("<i", raw, off)[0] - pos - add
                        n = obj.secs[ro][4]
                        if (a in results or a % align or node.section(a) != ".rodata"
                                or node.section(a + n - 1) != ".rodata" or any(taken[a:a + n])):
                            continue
                        body = obj.body(ro)
                        if body != node.read(a, n):
                            continue
                        sites = sites if sites is not None else rip_sites(cs, raw, f)
                        i = sites.get(off)
                        if i is None or i.address + i.size + i.disp != a + pos + add + 4:
                            continue
                        if body in (node.read(a - 1, n), node.read(a + 1, n)):
                            continue
                        for bit in (0, n // 2, n - 1):
                            bad = bytearray(body)
                            bad[bit] ^= 1
                            require(bp.compare_data(bad, body, [], {}, a)["raw_difference_offsets"] == [bit],
                                    "mutation")
                        text = body.decode("latin-1")
                        text = text if text.isascii() and text.isprintable() else None
                        results[a] = dict(va=hex(a), size=n, build=k, consumer=hex(f), length=length,
                                          consumer_dependency=dep, dependency=ORIGIN.get(text) or dep,
                                          symbol=re.sub("17h[0-9a-f]{16}E$", "E", symbol), input_sha256=digest(code),
                                          section=obj.secs[ro][0], instruction=hex(i.address),
                                          raw=i.bytes.hex(), op=i.mnemonic, field=off,
                                          symbol_offset=pos, addend=add, text=text), body
                        taken[a:a + n] = b"\1" * n
        print(k, "matched storage consumers", consumers, "cumulative inputs", len(results),
              sum(len(b) for _, b in results.values()))
    return results


def register(results, write):
    rows, records, data = [], [], bytearray()
    for a, (r, body) in sorted(results.items()):
        records.append(r)
        n = len(body)
        h = digest(body)
        label = "Rust literal for " + r["consumer"]
        if r["text"]:
            label += " " + json.dumps(r["text"], sort_keys=True)
        row = dict(id=f"node115-storage-literal-{a:x}", target="node115", component="storage",
                   label=label, section=".rodata", address=a, size=n, target_body_sha256=h,
                   source=dict(path=SOURCE, encoding="binary", offset=len(data), length=n, body_sha256=h),
                   source_kind="rustc 1.95.0 unmerged data",
                   boundary_basis="Complete relocation-free input section and PC32 reference",
                   evidence=REPORT, relocations=None)
        if r["dependency"]:
            row["dependency"] = r["dependency"]
        rows.append(row)
        data.extend(body)
    deps = sorted({r["dependency"] for r in records if r["dependency"]})
    stats = dict(bytes=len(data), sections=len(rows),
                 first_party_bytes=sum(r["size"] for r in records if not r["dependency"]),
                 dependency_bytes={d: sum(r["size"] for r in records if r["dependency"] == d) for d in deps},
                 consumers=len({r["consumer"] for r in records}),
                 builds=dict(Counter(r["build"] for r in records)))
    print("node #115", scan.SHA256)
    print(json.dumps(stats, sort_keys=True), digest(data))
    for r in records:
        print(r["va"], r["size"], r["consumer"], r["instruction"], r["raw"], r["dependency"] or "first-party",
              json.dumps(r["text"], sort_keys=True))
    report = (json.dumps(dict(target_sha256=scan.SHA256, builds=list(BUILDS), metrics=stats,
                              sections=records), indent=1, sort_keys=True) + "\n").encode()
    shard = dict(schema_version=1, windows=[], data_windows=rows)
    index = json.loads((ROOT / INDEX).read_bytes(), object_pairs_hook=bp.unique_object)
    require(index["targets"]["node115"]["sha256"] == scan.SHA256, "target")
    if write:
        (ROOT / SOURCE).write_bytes(data)
        (ROOT / REPORT).write_bytes(report)
        index["evidence_sha256"].update({SOURCE: digest(data), REPORT: digest(report)})
        (ROOT / SHARD).write_text(json.dumps(shard, indent=1, sort_keys=True) + "\n")
        if SHARD not in index["shards"]:
            index["shards"].append(SHARD)
        (ROOT / INDEX).write_text(json.dumps(index, indent=2, sort_keys=True) + "\n")
    require((ROOT / SOURCE).read_bytes() == data and (ROOT / REPORT).read_bytes() == report
            and bp.load_registry(ROOT, SHARD) == shard and SHARD in index["shards"], "replay")
    components = json.loads((ROOT / "research/components.json").read_bytes())["components"]
    covered = bp.load_coverage(ROOT, INDEX, components)["data_windows"]
    checked = [r for r in covered if r["evidence"] == REPORT]
    require(len(checked) == len(rows) and all(r["raw_equal"] and not r["relocation_bytes"] for r in checked),
            "catalogue comparison")
    print("All input bytes equal without masks. Both shifts and three bit flips per section rejected.")


def verify():
    """Check records, compiled bytes, shard rows and the PC32 operands against #115 without building."""
    node = scan.Node()
    doc = json.loads((ROOT / REPORT).read_bytes())
    require(doc["target_sha256"] == scan.SHA256, "target")
    data = (ROOT / SOURCE).read_bytes()
    shard = bp.load_registry(ROOT, SHARD)["data_windows"]
    require(len(shard) == len(doc["sections"]), "rows")
    off = 0
    for r, row in zip(doc["sections"], shard):
        a, n = int(r["va"], 16), r["size"]
        require(data[off:off + n] == node.read(a, n) and row["address"] == a
                and row["source"]["offset"] == off and row["component"] == "storage", r["va"])
        ins, raw = int(r["instruction"], 16), bytes.fromhex(r["raw"])
        require(node.read(ins, len(raw)) == raw, "instruction " + r["instruction"])
        disp = struct.unpack_from("<i", raw, len(raw) - 4)[0]
        require(ins + len(raw) + disp == a + r["symbol_offset"] + r["addend"] + 4, "pc32 " + r["va"])
        require(row.get("dependency") == r["dependency"], "dependency " + r["va"])
        off += n
    require(off == len(data), "length")
    return len(shard), off


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("out", type=Path, nargs="?")
    ap.add_argument("--build-dbcgu", type=Path)
    ap.add_argument("--register", action="store_true")
    ap.add_argument("--verify", action="store_true")
    args = ap.parse_args()
    if args.build_dbcgu:
        build_dbcgu(args.build_dbcgu)
    elif args.verify:
        print("verified", *verify())
    else:
        register(compare(args.out), args.register)
