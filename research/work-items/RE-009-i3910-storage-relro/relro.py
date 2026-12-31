"""Storage .data.rel.ro inputs whose every pointer slot is checked against compiled targets (issue 3910).

Consumers are compiled functions of the storage-literals builds that equal registered storage windows
outside their relocation fields. A PC32 field naming a .data.rel.ro input section gives its node address.
Every R_X86_64_64 slot of the compiled section must sit where the node has an R_X86_64_RELATIVE word,
and the node addend must hold the compiled slot target: a function body equal outside its own relocation
fields, or the same string bytes. All other bytes must be equal without mask.
"""
import argparse
import json
from pathlib import Path
import re
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.with_name("RE-009-i3910-storage-literals")))
import literals  # noqa: E402

lit, bp, digest, require, scan, objects = (literals.literal, literals.bp, literals.digest, literals.require,
                                           literals.scan, literals.objects)
INDEX = literals.INDEX
BUILDS = dict(literals.BUILDS, oor="oor/target/release/deps", props="props/release/deps")
REPORT = (HERE / "records.json").relative_to(ROOT).as_posix()
SOURCE = (HERE / "relro.bin").relative_to(ROOT).as_posix()
SHARD = "research/data-windows/storage-relro.json"
RULES = [
    (r"^/rustc/[0-9a-f]{40}/library/(core|alloc|std)/", None),
    (r"^/home/ubuntu/hl/code_Mainnet/z_vendor/", "vendored-crates"),
    (r"rocksdb", "vendored-crates"),
    (r"alloc\.\.string\.\.String|alloc6string", "rust-alloc"),
    (r"4core3fmtNtB5_5ErrorNtB5_5Debug", "rust-core"),
    (r"std4sync4once", "rust-std"),
    (r"^failed to fill whole buffer$", "rust-std"),
]
HASH = re.compile(r"17h[0-9a-f]{16}E$")


def origin(names):
    for name in names:
        for pattern, tag in RULES:
            m = re.search(pattern, name)
            if m:
                return tag or "rust-" + m[1]
    return None


def zero_fields(obj, sec):
    code = obj.body(sec)
    return all(not any(code[o:o + 4]) for o, k, _, _ in obj.rela(sec) if k in (2, 4, 9, 41, 42))


VENDOR = "/home/ubuntu/hl/code_Mainnet/z_vendor/rocksdb"


def build_remap(out):
    """Owned-open variant a with the rocksdb crate root remapped to the node path prefix (oor)."""
    import shutil
    import subprocess
    d = chr(36)
    s = (HERE.with_name("RE-009-i3910-owned-open") / "build.sh").read_text().replace("work/core13-", "work/core13r-")
    cp = next(line for line in s.splitlines() if line.startswith("cp -R"))
    old = "--remap-path-prefix=" + chr(92) + chr(34) + d + "dst=" + d + "CARGO_MANIFEST_DIR" + chr(92) + chr(34)
    new = "--remap-path-prefix=" + chr(92) + chr(34) + d + "dst=" + VENDOR + chr(92) + chr(34)
    fix = "sed -i " + chr(34) + "s|" + old + "|" + new + "|" + chr(34) + " " + chr(34) + d + "p/open-build.sh" + chr(34)
    check = "grep -q " + chr(34) + "dst=" + VENDOR + chr(34) + " " + chr(34) + d + "p/open-build.sh" + chr(34)
    require(s.count(cp) == 1 and not (ROOT / "work/core13r-a").exists() and not (out / "oor").exists(), "remap build")
    script = out / "oor-build.sh"
    script.write_text(s.replace(cp, cp + chr(10) + fix + chr(10) + check))
    subprocess.run(["bash", str(script), "a"], cwd=ROOT, check=True)
    shutil.move(str(ROOT / "work/core13r-a"), str(out / "oor"))


class Build:
    def __init__(self, folder):
        self.objs = list(objects.load([folder]))
        self.glob = {}
        for o in self.objs:
            for name, i in o.globals.items():
                self.glob.setdefault(name, (o, i))

    def resolve(self, obj, si):
        sym = obj.syms[si]
        if sym[3] == 0:
            hit = self.glob.get(sym[0])
            if not hit:
                return None
            obj, si = hit
            sym = obj.syms[si]
        return obj, si, sym[3], sym[4]


def check_slot(node, build, obj, si, add, target):
    """Return (kind, name) for a verified slot or (None, reason)."""
    r = build.resolve(obj, si)
    if r is None:
        return None, "unresolved"
    o2, s2, sec2, val = r
    name, typ, flags = o2.secs[sec2][:3]
    if flags & objects.EXEC:
        code = o2.body(sec2)
        if val + add or not zero_fields(o2, sec2):
            return None, "function offset or fields"
        if not lit.matches(code, o2.rela(sec2), node.read(target, len(code))):
            return None, "function differs"
        return "function", HASH.sub("E", o2.syms[s2][0] or name[len(".text."):])
    if name.startswith(".rodata") and typ == 1 and not o2.rela(sec2):
        body = o2.body(sec2)
        at = val + add
        piece = body[at:body.index(b"\0", at) + 1] if flags & objects.STRINGS else body
        start = target if flags & objects.STRINGS else target - at
        if piece != node.read(start, len(piece)):
            return None, "string differs"
        return "string", piece.rstrip(b"\0").decode("latin-1")
    return None, "slot kind " + name[:24]


def compare(out):
    node = scan.Node()
    rel = node.relocations()
    wanted = lit.consumers(node, True)
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    taken = bytearray(len(node.data))
    for r in bp.load_registry(ROOT, INDEX)["data_windows"]:
        if r["evidence"] != REPORT:
            taken[r["address"]:r["address"] + r["size"]] = b"\1" * r["size"]
    results, rejected = {}, {}
    for k, sub in BUILDS.items():
        folder = out / sub
        require(folder.is_dir(), k)
        build = Build(folder)
        for obj in build.objs:
            for _, (symbol, _, _, sec, value, length) in obj.funcs:
                if value or length != obj.secs[sec][4] or not zero_fields(obj, sec):
                    continue
                code = obj.body(sec)
                for f, owner, dep in wanted.get((length, code[0]), ()):
                    raw = node.read(f, length)
                    if owner != "storage" or not lit.matches(code, obj.rela(sec), raw):
                        continue
                    sites = None
                    for off, kind, si, add in obj.rela(sec):
                        hit = build.resolve(obj, si) if kind == 2 else None
                        if hit is None or not 0 < hit[2] < len(hit[0].secs):
                            continue
                        dobj, _, ro, val = hit
                        name, typ, _, _, n, _, align = dobj.secs[ro]
                        if not name.startswith(".data.rel.ro") or typ != 1:
                            continue
                        a = f + off + struct.unpack_from("<i", raw, off)[0] - val - add
                        if a in results or a % align or node.section(a) != ".data.rel.ro" \
                                or node.section(a + n - 1) != ".data.rel.ro":
                            continue
                        sites = sites if sites is not None else literals.rip_sites(cs, raw, f)
                        i = sites.get(off)
                        if i is None or i.address + i.size + i.disp != a + val + add + 4:
                            continue
                        body, slots, reason = bytearray(dobj.body(ro)), [], None
                        for o2, k2, s2, a2 in dobj.rela(ro):
                            word = rel.get(a + o2)
                            if k2 != 1 or word is None or word[0] != 8:
                                reason = "slot type"
                                break
                            what, label = check_slot(node, build, dobj, s2, a2, word[2])
                            if what is None:
                                reason = label
                                break
                            slots.append(dict(offset=o2, addend=word[2], kind=what, name=label))
                            body[o2:o2 + 8] = bytes(8)
                        if reason is None:
                            if {x - a for x in rel if a <= x < a + n} != {s["offset"] for s in slots}:
                                reason = "slot set"
                            elif bytes(body) != node.read(a, n):
                                reason = "bytes"
                            elif any(taken[a:a + n]):
                                reason = "taken"
                        if reason:
                            rejected.setdefault(a, (n, hex(f), reason))
                            continue
                        tag = origin([s["name"] for s in slots])
                        results[a] = dict(va=hex(a), size=n, build=k, consumer=hex(f), consumer_dependency=dep,
                                          dependency=tag or dep, section=name, instruction=hex(i.address),
                                          raw=i.bytes.hex(), field=off, symbol_offset=val, addend=add,
                                          slots=slots), bytes(body)
                        taken[a:a + n] = b"\1" * n
        print(k, "cumulative", len(results), sum(len(b) for _, b in results.values()))
    for a in sorted(set(rejected) - set(results)):
        n, f, reason = rejected[a]
        print("rejected", hex(a), n, f, reason)
    return results


def describe(r, body):
    kinds = {s["kind"] for s in r["slots"]}
    names = [s["name"] for s in r["slots"]]
    if kinds == {"string"} and r["size"] == 24 and names[0].endswith(".rs") and r["slots"][0]["offset"] == 0:
        length, line, column = struct.unpack_from("<QII", body, 8)
        if length == len(names[0]):
            path = names[0].split("/library/")[1] if names[0].startswith("/rustc/") else names[0].split("/z_vendor/")[-1]
            return f"Location {path}:{line}:{column}"
    if kinds == {"string"}:
        return "str record " + json.dumps(names[0], sort_keys=True)
    return "vtable [" + ", ".join(f"+{s["offset"]} {s["name"][:60]}" for s in r["slots"]) + "]"


def taken_elsewhere():
    """Data-window extents another packet registered: those sections are reported, not registered again."""
    index = json.loads((ROOT / INDEX).read_bytes())
    out = []
    for path in [INDEX] + [p for p in index["shards"] if p != SHARD]:
        doc = json.loads((ROOT / path).read_bytes())
        for w in doc.get("data_windows", []) if isinstance(doc, dict) else []:
            if w.get("target") == "node115" and not w["id"].startswith("node115-storage-relro-"):
                a = int(w["address"], 16) if isinstance(w["address"], str) else w["address"]
                out.append((a, a + w["size"], w["id"], w["evidence"]))
    return out


def register(results, write):
    rows, records, data = [], [], bytearray()
    taken = taken_elsewhere()
    for a, (r, body) in sorted(results.items()):
        hit = [t for t in taken if t[0] < a + len(body) and a < t[1]]
        if hit:
            print("already registered", hex(a), len(body), *[t[2] + " " + t[3] for t in hit])
    results = {a: v for a, v in results.items() if not any(t[0] < a + len(v[1]) and a < t[1] for t in taken)}
    for a, (r, body) in sorted(results.items()):
        r = dict(r, relocations=[dict(offset=s["offset"], width=8, kind=8, addend=s["addend"]) for s in r["slots"]])
        idx = len(records)
        records.append(r)
        n, h = len(body), digest(body)
        row = dict(id=f"node115-storage-relro-{a:x}", target="node115", component="storage",
                   label=f"{describe(r, body)} read by {r["consumer"]}", section=".data.rel.ro", address=a, size=n,
                   target_body_sha256=h,
                   source=dict(path=SOURCE, encoding="binary", offset=len(data), length=n, body_sha256=h),
                   source_kind="rustc 1.95.0 .data.rel.ro input section of a storage harness build; slot "
                               "addends are the node .rela.dyn values, each checked to hold the compiled slot target",
                   boundary_basis="Complete relocatable input section and PC32 reference from a compiled consumer",
                   evidence=REPORT, relocations=dict(path=REPORT, pointer=["sections", idx, "relocations"]))
        require(bool(r["dependency"]), "untagged " + r["va"])
        row["dependency"] = r["dependency"]
        rows.append(row)
        data.extend(body)
    deps = sorted({r["dependency"] for r in records})
    stats = dict(bytes=len(data), sections=len(rows), slots=sum(len(r["slots"]) for r in records),
                 dependency_bytes={d: sum(r["size"] for r in records if r["dependency"] == d) for d in deps},
                 consumers=len({r["consumer"] for r in records}))
    print("node #115", scan.SHA256)
    print(json.dumps(stats, sort_keys=True), digest(data))
    for r in records:
        print(r["va"], r["size"], r["consumer"], r["instruction"], r["raw"], r["dependency"],
              describe(r, results[int(r["va"], 16)][1]))
        for s in r["slots"]:
            print("   slot", s["offset"], hex(s["addend"]), s["kind"], s["name"])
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
    require(len(checked) == len(rows) and all(r["raw_equal"] for r in checked), "catalogue comparison")
    print("All", len(rows), "sections equal outside their RELATIVE slots; every slot target checked.")


def verify():
    """Check records, bytes, slots and PC32 operands against the node without building."""
    node = scan.Node()
    rel = node.relocations()
    doc = json.loads((ROOT / REPORT).read_bytes())
    require(doc["target_sha256"] == scan.SHA256, "target")
    data = (ROOT / SOURCE).read_bytes()
    shard = bp.load_registry(ROOT, SHARD)["data_windows"]
    require(len(shard) == len(doc["sections"]), "rows")
    off = 0
    for r, row in zip(doc["sections"], shard):
        a, n = int(r["va"], 16), r["size"]
        require(data[off:off + n] == node.read(a, n) and row["address"] == a, r["va"])
        require({x - a for x in rel if a <= x < a + n} == {s["offset"] for s in r["slots"]}, "slots " + r["va"])
        for s in r["slots"]:
            require(rel[a + s["offset"]][0] == 8 and rel[a + s["offset"]][2] == s["addend"], "addend " + r["va"])
            if s["kind"] == "string":
                text = s["name"].encode("latin-1")
                require(node.read(s["addend"], len(text)) == text, "string " + r["va"])
        ins, raw = int(r["instruction"], 16), bytes.fromhex(r["raw"])
        require(node.read(ins, len(raw)) == raw, "instruction " + r["instruction"])
        disp = struct.unpack_from("<i", raw, len(raw) - 4)[0]
        require(ins + len(raw) + disp == a + r["symbol_offset"] + r["addend"] + 4, "pc32 " + r["va"])
        require(row["dependency"] == r["dependency"] == origin([s["name"] for s in r["slots"]]), "tag " + r["va"])
        off += n
    require(off == len(data), "length")
    return len(shard), off


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("out", type=Path, nargs="?")
    ap.add_argument("--register", action="store_true")
    ap.add_argument("--verify", action="store_true")
    ap.add_argument("--build-remap", type=Path)
    args = ap.parse_args()
    if args.build_remap:
        build_remap(args.build_remap)
    elif args.verify:
        print("verified", *verify())
    else:
        register(compare(args.out), args.register)
