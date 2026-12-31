#!/usr/bin/env python3
"""Unwind records and data objects of vaults functions of node #115, from rebuilt objects of merged packets.

  packet.py --build DIR [CASE...]  stage and build the harnesses of cases.json; ThinLTO objects go to DIR/obj/CASE
  packet.py --write DIR            compare them with #115 and write results.tsv, records.jsonl, records.json, objects.bin
  packet.py --rebuilt DIR          the same comparison, and require the stored files byte for byte
  packet.py                        check the stored files against #115 and run the corruption controls

The node binary is read as data. Neither it nor a rebuilt program is ever run.
"""
import argparse
import bisect
import collections
import hashlib
import importlib.util
import json
import os
import re
import shutil
import struct
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ITEMS = ROOT / "research/work-items"
REL = HERE.relative_to(ROOT).as_posix()
SHARD = "research/data-windows/five-vaults-1225-data.json"
TRIPLE = "x86_64-unknown-linux-gnu"
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


base = load("vaults_match_packet", ITEMS / "RE-001-i3925-vaults-distribute-match/packet.py")
compare = load("unwind_comparison_compare", ITEMS / "RE-002-node115-unwind-comparison/compare.py")
unwind = compare.unwind
CASES = json.loads((HERE / "cases.json").read_text())
HEADER = "start\tpacket\tprior\tresult\trecord\tseen\tliteral\tbuild\tsymbol"
sha = lambda b: hashlib.sha256(b).hexdigest()


def need(ok, why):
    if not ok:
        raise AssertionError(why)


# ---------------------------------------------------------------- build

VENDOR = ROOT / "src/node115-risk-spot-keyed-refresh/vendor"
JEMALLOC = {
    "libc": ROOT / "src/net-utils/vendor/libc-0.2.191",
    "tikv-jemallocator": VENDOR / "tikv-jemallocator-0.6.0",
    "cc": VENDOR / "cc-1.14.0",
    "find-msvc-tools": VENDOR / "find-msvc-tools-0.1.18",
    "shlex": ROOT / "src/node115-consensus/vendor/shlex-2.0.1",
}


def stage(name, folder):
    """Copy the harness of a case and apply the edits that the recipe of its packet makes."""
    case, h = CASES[name], folder / "harness"
    source = ITEMS / case["harness"]
    shutil.copytree(source, h)
    for patch in case.get("patches", []):
        subprocess.run(["patch", "-s", "-p1", "-i", str(ITEMS / patch)], cwd=h, check=True)
    if name == "create-row":  # build.sh of that packet joins three packets
        (h / "src").mkdir()
        for f in ("lib.rs", "main.rs", "sub_account.rs"):
            (h / f).rename(h / "src" / f)
        for f in ("err.rs", "map.rs", "hash.rs"):
            shutil.copy(ITEMS / "RE-010-i3925-vaults-address-abi/harness/src" / f, h / "src")
        shutil.copytree(ITEMS / "RE-001-i3925-vaults-subaccount-modify-cleanup/harness/base", h / "base")
    if name == "rename":  # build.sh of RE-010-i3925-vaults-rename-exits
        f = h / "l1/src/sub_account.rs"
        s = f.read_text()
        i = s.index("        let Some(sub_accounts)", s.index("    pub fn modify_sub_account("))
        lookup = (ITEMS / "RE-010-i3925-vaults-rename-exits/lookup.rs").read_text().rstrip()
        f.write_text(s[:i] + lookup + s[s.index("\n    }", i):])
    if name == "json-state":  # README of RE-010-i3925-vaults-json-state: two attributes in a copy of serde_json
        shutil.copytree(ROOT / "src/node-runtime/vendor/serde_json-1.0.154", folder / "json")
        shutil.copytree(ROOT / "src/node-runtime/vendor/serde_core-1.0.229", folder / "core")
        f = folder / "json/src/ser.rs"
        lines = f.read_text().splitlines(True)
        lines[644] = lines[644].replace("inline", "inline(always)", 1)
        lines[1598] = lines[1598].replace("inline", "inline(never)", 1)
        f.write_text("".join(lines))
    for file, old, new in case.get("edits", []):
        s = (h / file).read_text()
        need(old in s, f"{name}: {file} lacks {old!r}")
        (h / file).write_text(s.replace(old, new))
    # Paths of the copy, and the bindings of jemalloc without its C library: nothing is linked.
    manifests = sorted(h.rglob("Cargo.toml"))
    for f in manifests:
        s = re.sub(r"(\.\./){4,5}src/", f"{ROOT}/src/", f.read_text())
        s = re.sub(r"(\.\./){2,3}(RE-\d)", rf"{ITEMS}/\2", s)
        f.write_text(s)
    if any("jemallocator" in f.read_text() for f in manifests):
        jem = folder / "jemalloc-sys"
        shutil.copytree(next(VENDOR.glob("tikv-jemalloc-sys-*")), jem, ignore=shutil.ignore_patterns("jemalloc", "configure", "tests"))
        (jem / "build.rs").write_text('fn main() {\n    println!("cargo:rustc-cfg=prefixed");\n}\n')
        s = re.sub(r"(?m)^tikv-jemalloc-sys = .*\n", "", (h / "Cargo.toml").read_text())
        have = set(re.findall(r"(?m)^([\w-]+) = \{ path", s))
        lines = "".join(f'{k} = {{ path = "{v}" }}\n' for k, v in (JEMALLOC | {"tikv-jemalloc-sys": jem}).items() if k not in have)
        s = s if "[patch.crates-io]\n" in s else s + "\n[patch.crates-io]\n"
        (h / "Cargo.toml").write_text(s.replace("[patch.crates-io]\n", "[patch.crates-io]\n" + lines))
    return h / "Cargo.toml"


def build(out, names):
    for name in names or CASES:
        case, tmp, keep = CASES[name], out / "tmp", out / "obj" / name
        for d in (tmp, keep):
            shutil.rmtree(d, ignore_errors=True)
            d.mkdir(parents=True)
        flags = ["-Csave-temps", f"-Clinker={shutil.which('true')}", *case.get("flags", [])]
        if "rustc" in case:  # one source file
            subprocess.run(["rustc", "+1.95.0", "--target", TRIPLE, *flags, str(ITEMS / case["rustc"])], cwd=tmp, check=True, stderr=subprocess.DEVNULL)
            collect(name, tmp, keep)
            continue
        manifest = stage(name, tmp)
        env = dict(os.environ, CARGO_INCREMENTAL="0",
                   RUSTFLAGS=" ".join(flags).replace("ROOT", str(ROOT)))
        args = [x for k, v in case.get("units", {}).items() for x in ("--config", f"profile.release.package.{k}.codegen-units={v}")]
        subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--quiet", "--target", TRIPLE, "--manifest-path", str(manifest),
                        "--target-dir", str(tmp / "target"), *args, *case.get("args", [])], env=env, check=True, stderr=subprocess.DEVNULL)
        collect(name, tmp / "target" / TRIPLE / "release", keep)


def collect(name, folder, keep):
    """Keep the objects after ThinLTO."""
    n = 0
    for f in sorted(folder.rglob("*.rcgu.o")):
        # Those of the dependencies end in .rcgu.o.rcgu.o; those of the binary crate have the bitcode beside them.
        if f.name.endswith(".rcgu.o.rcgu.o") or Path(str(f)[:-1] + "thin-lto-after-pm.bc").exists():
            shutil.copy(f, keep)
            n += 1
    shutil.rmtree(keep.parents[1] / "tmp")
    print(f"built {name}: {n} objects", flush=True)


# ---------------------------------------------------------------- compare

class Obj(base.Obj):
    def __init__(self, path):
        super().__init__(path)
        with open(path, "rb") as f:
            table = base.ELFFile(f).get_section_by_name(".symtab")
            self.symbols = list(table.iter_symbols()) if table else []


class Finder:
    """Data objects that are reached from functions equal to #115 functions."""

    def __init__(self, target):
        self.t, self.found = target, {}
        self.size = collections.defaultdict(list)
        for a in sorted({int(x, 16) for c in CASES.values() for x in c["functions"]}):
            self.size[target.fde[a] - a].append(a)
        self.matched = collections.defaultdict(set)

    def define(self, objs):
        """Data symbols that another object of the build defines (constants that ThinLTO shares between units)."""
        self.defined = {}
        for obj in objs:
            for sym in obj.symbols:
                i = sym["st_shndx"]
                if isinstance(i, int) and sym["st_info"]["bind"] == "STB_GLOBAL" and not obj.sections[i]["sh_flags"] & 4:
                    self.defined[sym.name] = obj, i, sym["st_value"]

    def objects(self, case, obj):
        for f in obj.funcs:
            for a in self.size.get(len(f[1]), []):
                if hex(a) not in CASES[case]["functions"] or not base.same_function(self.t, f, a):
                    continue
                self.matched[case].add(a)
                for off, kind, sym, addend in f[2]:
                    if kind not in base.PC:
                        continue
                    home, i, value = obj, sym["st_shndx"], sym["st_value"]
                    if i == "SHN_UNDEF" and sym.name in self.defined:
                        home, i, value = self.defined[sym.name]
                    if not isinstance(i, int) or home.sections[i]["sh_flags"] & 4:
                        continue
                    to = a + off + 4 + struct.unpack("<i", self.t.read(a + off, 4))[0]
                    self.add(case, home, i, value + addend + 4, to, a, (f[3], f[4]) if home is obj else None, 0)

    def add(self, case, obj, i, at, to, fn, body, depth):
        s = obj.sections[i]
        if s["sh_type"] == "SHT_NOBITS" or s["sh_size"] > 65536:
            return
        text = obj.bytes(i)
        if s["sh_flags"] & 0x20:  # merged strings: one entry up to its NUL
            if s["sh_entsize"] == 1 and (at == 0 or text[at - 1] == 0):
                src = text[at:text.index(0, at) + 1]
                if src == self.t.read(to, len(src)) and (to, len(src)) not in self.found:
                    self.put(to, src, [], case, fn, "string")
            return
        rel = sorted((x, *r) for x, r in obj.relocs.get(i, {}).items())
        if rel and all(r[1] == 2 for r in rel):
            return body and self.table(case, obj, i, at, to, fn, body)
        ent = s["sh_entsize"] if s["sh_flags"] & 0x10 else 0
        lo, n = (at - at % ent, ent) if ent else (0, s["sh_size"])
        va, src = to - (at - lo), text[lo:lo + n]
        rel = [(x - lo, k, sym, ad) for x, k, sym, ad in rel if lo <= x < lo + n]
        if (va, n) in self.found or src != self.t.read(va, n) or any(r[1] != 1 or va + r[0] not in self.t.rel for r in rel):
            return
        rows = [dict(offset=r[0], width=8, kind=8, addend=self.t.rel[va + r[0]]) for r in rel]
        self.put(va, src, rows, case, fn, "literal" if ent else "static" if s.name.startswith(".data.") and not s.name.startswith(".data.rel.ro") else "object")
        for x, _, sym, ad in rel:
            j = sym["st_shndx"]
            if isinstance(j, int) and not obj.sections[j]["sh_flags"] & 4 and depth < 3:
                self.add(case, obj, j, sym["st_value"] + ad, self.t.rel[va + x], fn, body, depth + 1)

    def table(self, case, obj, i, at, to, fn, body):
        """A jump table: 32-bit distances from the table to labels of the same function, placed at the #115 addresses."""
        starts = {sym["st_value"] + ad + 4 for sec in obj.relocs.values() for _, (k, sym, ad) in sec.items() if k in base.PC and sym["st_shndx"] == i}
        end = min([x for x in starts if x > at], default=obj.sections[i]["sh_size"])
        out = b""
        for x in range(at, end, 4):
            r = obj.relocs[i].get(x)
            if r is None or r[1]["st_shndx"] != body[0]:
                break
            label = r[1]["st_value"] + r[2] - (x - at) - body[1]
            out += struct.pack("<i", fn + label - to)
        if out and out == self.t.read(to, len(out)):
            self.put(to, out, [], case, fn, "jump table")

    def put(self, va, src, rows, case, fn, kind):
        self.found[va, len(src)] = dict(address=va, size=len(src), section=self.t.section(va), kind=kind, case=case, function=hex(fn),
                                        source=src, relocations=rows)


def enc(frame):
    return {f: (frame[f].hex() if isinstance(frame[f], bytes) else frame[f]) for f in unwind.FIELDS}


def dec(rec):
    out = {f: bytes.fromhex(rec[f]) if f in ("cfa", "cie", "lsda") and isinstance(rec[f], str) else rec[f] for f in unwind.FIELDS}
    return out | (dict(types=tuple(out["types"])) if out["types"] is not None else {})


def measure(out):
    """Everything that is stored, computed from the objects of a build."""
    target, elf = base.Target(), unwind.load_target()
    finder, frames = Finder(target), {}
    for case in CASES:
        files = sorted((out / "obj" / case).glob("*.rcgu.o"))
        objs = [Obj(f) for f in files]
        finder.define(objs)
        for f, obj in zip(files, objs):
            parsed = unwind.Object(f.read_bytes())
            finder.objects(case, obj)
            symbols = {(shndx, offset): names[0] for names, shndx, offset, _ in parsed.functions()}
            wanted = {int(x, 16) for x in CASES[case].get("unwind", [])}
            for name, body, rel, shndx, offset in obj.funcs:
                for a in wanted & set(finder.size.get(len(body), [])):
                    if a not in frames and base.same_function(target, (name, body, rel, shndx, offset), a):
                        frames[a] = case, symbols[shndx, offset], parsed.frame(shndx, offset), len(body) - 4 * len(rel)
    for case, c in CASES.items():
        need({hex(a) for a in finder.matched[case]} == set(c["functions"]), f"{case}: matched {sorted(map(hex, finder.matched[case]))}")
    rows, records = [HEADER], []
    for a, (case, symbol, frame, literal) in sorted(frames.items()):
        why, ident = unwind.cause(frame, elf.frame(a)), compare.digest(frame)
        symbol = re.sub(r"17h[0-9a-f]{16}E", "E", symbol)
        rows.append(f"{a:x}\t{CASES[case]['owner']}\t-\t{why}\t{ident}\t1\t{literal}\t{REL}/cases.json#{case}\t{symbol}")
        records.append(json.dumps(dict(start=f"{a:x}", result=why, record=ident, symbol=symbol, case=case, compiled=enc(frame)), sort_keys=True))
    return "\n".join(rows) + "\n", "\n".join(records) + "\n", finder.found


def freeze(out, objects):
    blob, rows = b"", []
    for o in objects:
        src = o.pop("source")
        rows.append(o | dict(offset=len(blob), body_sha256=sha(src)))
        blob += src
    doc = dict(schema_version=1, target="node115", target_sha256=base.SHA, objects=rows)
    (out / "objects.bin").write_bytes(blob)
    (out / "records.json").write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n")


def write(out, components):
    results, records, found = measure(out)
    objects = [found[k] | dict(component=components[hex(k[0])]) for k in sorted(found) if hex(k[0]) in components]
    need(len(objects) == len(components), "an object of the plan was not found")
    (HERE / "results.tsv").write_text(results)
    (HERE / "records.jsonl").write_text(records)
    freeze(HERE, objects)


def rebuilt(out):
    results, records, found = measure(out)
    # Symbol names contain crate hashes that depend on the build folder, so they are left out.
    rows = lambda text: [line.rsplit("\t", 1)[0] for line in text.splitlines()]
    frames = lambda text: [json.loads(line) | dict(symbol=None) for line in text.splitlines()]
    need(rows(results) == rows((HERE / "results.tsv").read_text()), "results.tsv differs from the rebuild")
    need(frames(records) == frames((HERE / "records.jsonl").read_text()), "records.jsonl differs from the rebuild")
    blob = (HERE / "objects.bin").read_bytes()
    stored = json.loads((HERE / "records.json").read_text())["objects"]
    for o in stored:
        new = found[o["address"], o["size"]]
        need(new["source"] == blob[o["offset"]:o["offset"] + o["size"]] and new["relocations"] == o["relocations"], hex(o["address"]))
    print(f"rebuild gives the same {len(results.splitlines()) - 1} unwind records and {len(stored)} data objects")


# ---------------------------------------------------------------- check

def check_unwind(elf, rows, records):
    need(rows[0] == HEADER and len(rows) == len(records) + 1, "rows")
    count = collections.Counter()
    wanted = {int(x, 16) for c in CASES.values() for x in c.get("unwind", [])}
    seen = set()
    for line, rec in zip(rows[1:], records):
        start, owner, _, result, ident, _, _, where, _ = line.split("\t")
        a, case = int(start, 16), where.split("#")[1]
        need(a not in seen and hex(a) in CASES[case]["unwind"] and owner == CASES[case]["owner"], f"{start}: unexpected row")
        seen.add(a)
        frame = dec(rec["compiled"])
        need(rec["start"] == start and compare.digest(frame) == ident == rec["record"], f"{start}: digest")
        need(unwind.cause(frame, elf.frame(a)) == result, f"{start}: verdict")
        need((compare.digest(elf.frame(a)) == ident) == (result == "equal"), f"{start}: target digest")
        count[result] += 1
    need(seen == wanted, "missing rows")
    return dict(count)


def check_objects(target, objects, blob):
    slots, total, last = sorted(target.rel), 0, 0
    for o in objects:
        a, n = o["address"], o["size"]
        src, tgt = blob[o["offset"]:o["offset"] + n], target.read(a, n)
        need(a >= last and len(src) == n == len(tgt) and o["section"] == target.section(a), f"{a:#x}: extent")
        need(sha(src) == o["body_sha256"], f"{a:#x}: digest")
        dynamic = {s: (8, target.rel[s]) for s in slots[bisect.bisect_left(slots, a):bisect.bisect_left(slots, a + n)]}
        r = byte_progress.compare_data(src, tgt, o["relocations"], dynamic, a)
        need(r["raw_equal"] and r["relocation_qualified"], f"{a:#x}: differs")
        last, total = a + n, total + n
    need(total == len(blob), "objects.bin has other bytes")
    return total


def rejected(f, *args):
    try:
        f(*args)
    except (AssertionError, ValueError, KeyError):
        return True
    return False


def verify():
    target, elf = base.Target(), unwind.load_target()
    rows = (HERE / "results.tsv").read_text().splitlines()
    records = [json.loads(x) for x in (HERE / "records.jsonl").read_text().splitlines()]
    counts = check_unwind(elf, rows, records)
    objects, blob = json.loads((HERE / "records.json").read_text())["objects"], (HERE / "objects.bin").read_bytes()
    total = check_objects(target, objects, blob)
    copy = lambda x: json.loads(json.dumps(x, sort_keys=True))
    # Controls: one changed bit in every object, relocation and unwind record.
    for k, o in enumerate(objects):
        bad = bytearray(blob)
        bad[o["offset"]] ^= 1
        changed = copy(objects)
        changed[k]["body_sha256"] = sha(bytes(bad[o["offset"]:o["offset"] + o["size"]]))
        need(rejected(check_objects, target, changed, bytes(bad)), f"control: {o['address']:#x}")
        for j in range(len(o["relocations"])):
            changed = copy(objects)
            changed[k]["relocations"][j]["addend"] += 1
            need(rejected(check_objects, target, changed, blob), f"control: relocation of {o['address']:#x}")
    for k in range(len(records)):
        bad = copy(records)
        cfa = bytearray.fromhex(bad[k]["compiled"]["cfa"])
        cfa[1] ^= 1
        bad[k]["compiled"]["cfa"] = cfa.hex()
        bad[k]["record"] = compare.digest(dec(bad[k]["compiled"]))
        line = rows[k + 1].split("\t")
        line[4] = bad[k]["record"]
        need(rejected(check_unwind, elf, rows[:k + 1] + ["\t".join(line)] + rows[k + 2:], bad), f"control: unwind of {records[k]['start']}")
    relocations = sum(len(o["relocations"]) for o in objects)
    print(f"verified {len(records)} unwind records {json.dumps(counts, sort_keys=True)}; {len(objects)} data objects {total} bytes "
          f"{relocations} relocations; {len(records) + len(objects) + relocations} controls rejected")


def shard():
    """The data windows of this packet (registration in the index is separate)."""
    rows = []
    for i, o in enumerate(json.loads((HERE / "records.json").read_text())["objects"]):
        rows.append(dict(
            id=f"node115-i3925-vaults-data-{o['address']:x}", target="node115", component=o["component"],
            label=f"{o['kind']} of {o['function']} (case {o['case']}, {HERE.name}) ({o['address']:#x})", section=o["section"],
            address=o["address"], size=o["size"], target_body_sha256=o["body_sha256"],
            source=dict(path=f"{REL}/objects.bin", encoding="binary", offset=o["offset"], length=o["size"], body_sha256=o["body_sha256"]),
            source_kind="first-party clean-room rebuild",
            boundary_basis="Section, merge entry or jump table of the rebuilt object, reached from a function equal outside relocations",
            evidence=f"{REL}/records.json",
            relocations=dict(path=f"{REL}/records.json", pointer=["objects", i, "relocations"]) if o["relocations"] else None))
    return dict(schema_version=1, windows=[], data_windows=rows)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--build", type=Path)
    ap.add_argument("--write", type=Path)
    ap.add_argument("--rebuilt", type=Path)
    ap.add_argument("--shard", action="store_true")
    ap.add_argument("cases", nargs="*")
    a = ap.parse_args()
    if a.build:
        return build(a.build.resolve(), a.cases)
    if a.write:
        write(a.write, json.loads((HERE / "components.json").read_text()))
    if a.rebuilt:
        rebuilt(a.rebuilt)
    if a.shard:
        (ROOT / SHARD).write_text(json.dumps(shard(), separators=(",", ":"), sort_keys=True) + "\n")
    verify()


if __name__ == "__main__":
    main()
