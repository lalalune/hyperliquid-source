"""Compare rustc drop glue of a minimal boxed-future model with five #115 info-api future destructors, vtables included. Static; runs no node code."""
import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "research/work-items/RE-002-node115-std-census")]
from byte_progress import compare  # noqa: E402
from census import object_functions  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import eh_frame_records  # noqa: E402

NODE = "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
WI = "research/work-items/"
HARNESSES = {
    "own": WI + "RE-015-node115-info-api-s64d-future-drop/harness",
}
BUILD = ["cargo", "+1.95.0", "rustc", "-p", "mybin", "--bin", "mybin", "--release",
         "--offline", "--locked", "--", "-C", "save-temps"]
DEALLOC, UNWIND = 0x64DF4A0, 0x63F0A50
ANCHORS = {"_rjem_sdallocx": DEALLOC, "_Unwind_Resume": UNWIND}
VTABLES = {
    0x29E1380: [(0x6442780, 56, 8, 0x2978FD0), (0x6442B20, 56, 8, 0x297ABC0), (0x6442B80, 56, 8, 0x2979680),
                (0x6442C80, 56, 8, 0x29789A0), (0x6442CE0, 56, 8, 0x2978CD0), (0x6442DC0, 56, 8, 0x2979F50)],
    0x29E1D20: [(0x6442820, 64, 8, 0x297A7D0)],
    0x29EE240: [(0x6442700, 96, 8, 0x29799D0)],
    0x29EFBF0: [(0x64428E0, 80, 8, 0x2979800), (0x6442900, 80, 8, 0x29786D0), (0x64429E0, 80, 8, 0x29781A0),
                (0x6442B00, 80, 8, 0x2979170), (0x6442D60, 80, 8, 0x29787E0)],
    0x29EFEE0: [(0x6443030, 112, 8, 0x297DFE0)],
}
CALLERS = {0x29E1380: [], 0x29E1D20: [], 0x29EE240: [], 0x29EFBF0: [], 0x29EFEE0: [0x297CAF6]}
CLOSURE = r"\$u7b\$\$u7b\$closure\$u7d\$\$u7d\$\$GT\$"
DROPS = [
    ("own", r"_ZN4core3ptr\d+drop_in_place\$LT\$mylib\.\.Inner\.\.q_str\.\." + CLOSURE, 0x29E1380, 0x29E139B),
    ("own", r"_ZN4core3ptr\d+drop_in_place\$LT\$mylib\.\.Inner\.\.q_str_u64\.\." + CLOSURE, 0x29E1D20, 0x29E1D3B),
    ("own", r"_ZN4core3ptr\d+drop_in_place\$LT\$mylib\.\.Inner\.\.q\.\." + CLOSURE, 0x29EE240, 0x29EE28B),
    ("own", r"_ZN4core3ptr\d+drop_in_place\$LT\$mylib\.\.Inner\.\.q_str_a20\.\." + CLOSURE, 0x29EFBF0, 0x29EFC0B),
    ("own", r"_ZN4core3ptr\d+drop_in_place\$LT\$mylib\.\.Handler\.\.bp\.\." + CLOSURE, 0x29EFEE0, 0x29EFFBB),
]


def _strict_object_pairs_212_2034(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def sources():
    out = {}
    for rel in HARNESSES.values():
        for path in sorted((ROOT / rel).rglob("*")):
            if path.is_file() and (path.suffix in (".rs", ".toml") or path.name == "Cargo.lock"):
                out[str(path.relative_to(ROOT))] = sha(path.read_bytes())
    return out


class Node:
    def __init__(self):
        self.data = (ROOT / NODE).read_bytes()
        require(sha(self.data) == SHA, "target digest")
        self.sections = sections(self.data)
        self.fdes = {r["start"]: r["end"] for r in eh_frame_records(self.data)[1]}
        text = next(s for s in self.sections if s["name"] == ".text")
        self.text = (text["address"], self.data[text["offset"]:text["offset"] + text["size"]])

    def read(self, va, size):
        row = next(s for s in self.sections if s["address"] and s["address"] <= va < s["address"] + s["size"])
        offset = row["offset"] + va - row["address"]
        return self.data[offset:offset + size]

    def vtables(self):
        rela = next(s for s in self.sections if s["name"] == ".rela.dyn")
        ptr = {slot: add for slot, _, add in struct.iter_unpack(
            "<QQq", self.data[rela["offset"]:rela["offset"] + rela["size"]])}
        return {s: (ptr[s], *struct.unpack("<QQ", self.read(s + 8, 16)), ptr[s + 24]) for s in VTABLES}

    def calls_to(self, target):
        """Direct call and jmp rel32 sites that reach target."""
        base, code = self.text
        return sorted(base + m.start() for m in re.finditer(rb"[\xe8\xe9]", code)
                      if m.start() + 5 <= len(code)
                      and base + m.start() + 5 + struct.unpack_from("<i", code, m.start() + 1)[0] == target)


def relocation_symbols(raw, symbol):
    """Symbol of each relocation of one function section, in field order."""
    shoff, = struct.unpack_from("<Q", raw, 40)
    count, = struct.unpack_from("<H", raw, 60)
    headers = [struct.unpack_from("<IIQQQQIIQQ", raw, shoff + 64 * i) for i in range(count)]
    table = next(h for h in headers if h[1] == 2)
    shstr, strings = headers[struct.unpack_from("<H", raw, 62)[0]][4], headers[table[6]][4]

    def text(at):
        return raw[at:raw.index(b"\0", at)].decode()
    symbols = [struct.unpack_from("<IBBHQQ", raw, at) for at in range(table[4], table[4] + table[5], 24)]
    section = next(s[3] for s in symbols if s[0] and text(strings + s[0]) == symbol)
    rela = next(h for h in headers if h[1] == 4 and h[7] == section)
    rows = sorted(struct.unpack_from("<QQq", raw, at) for at in range(rela[4], rela[4] + rela[5], 24))
    names = []
    for _, info, _ in rows:
        row = symbols[info >> 32]
        names.append(text(strings + row[0]) if row[0] else text(shstr + headers[row[3]][0]))
    return names


def relative_slots(raw, rows):
    """RELATIVE relocation slots of a PIE image: slot -> addend."""
    rela = next(s for s in rows if s["name"] == ".rela.dyn")
    return {slot: add for slot, kind, add in struct.iter_unpack("<QQq", raw[rela["offset"]:rela["offset"] + rela["size"]])
            if kind & 0xFFFFFFFF == 8}


def node_vtables(node, start):
    """Every node vtable whose drop slot is start, as (slot, size, align, poll)."""
    slots = relative_slots(node.data, node.sections)
    return [(slot, *struct.unpack("<QQ", node.read(slot + 8, 16)), slots[slot + 24])
            for slot in sorted(s for s, add in slots.items() if add == start)]


def linked_layouts(binary):
    """start -> [size, align] from the vtables of the linked harness whose drop slot is the rebuilt glue."""
    raw = binary.read_bytes()
    rows = sections(raw)
    slots = relative_slots(raw, rows)
    names = subprocess.run(["nm", binary], capture_output=True, text=True, check=True).stdout.splitlines()
    out = dict()
    for _, pattern, start, _ in DROPS:
        drops = [int(p[0], 16) for p in (line.split() for line in names) if len(p) == 3 and re.match(pattern, p[2])]
        require(len(drops) == 1, "one linked copy of %#x glue" % start)
        found = set()
        for slot, add in slots.items():
            if add == drops[0]:
                row = next(s for s in rows if s["address"] and s["address"] <= slot + 8 < s["address"] + s["size"])
                found.add(struct.unpack_from("<QQ", raw, row["offset"] + slot + 8 - row["address"]))
        require(len(found) == 1, "one harness vtable layout for %#x" % start)
        out[start] = list(found.pop())
    return out


def plain(symbol):
    return re.sub(r"[.]llvm[.][0-9]+$", "", re.sub(r"^[.]text[.]", "", symbol))


def build(name, target_dir):
    env = dict(os.environ, CARGO_TARGET_DIR=str(target_dir))
    for pattern in ("my*", "libmy*"):
        for old in (target_dir / "release/deps").glob(pattern):
            old.unlink()
    harness = ROOT / HARNESSES[name]
    for path in harness.rglob("*.rs"):
        path.touch()
    subprocess.run(BUILD, cwd=harness, env=env, check=True)
    layouts = linked_layouts(target_dir / "release/mybin")
    found = {}
    for path in sorted((target_dir / "release/deps").glob("mybin-*.o")):
        raw = path.read_bytes()
        if raw[:4] != b"\x7fELF":
            continue
        for names, code, rows in object_functions(raw):
            for which, pattern, start, _ in DROPS:
                if which == name and any(re.match(pattern, n) for n in names):
                    body = (bytes(code), [{"offset": o, "kind": k, "addend": a, "width": 4} for o, k, a in rows],
                            [plain(s) for s in relocation_symbols(raw, names[0])], plain(names[0]), layouts[start])
                    require(found.setdefault(start, body)[:2] == body[:2], "local copies differ")
    return found


def generate(node, target_dir):
    found = {}
    for name in HARNESSES:
        found.update(build(name, target_dir / name))
    records, blob = [], b""
    for which, _, start, end in sorted(DROPS, key=lambda r: r[2]):
        require(start in found, f"{start:#x} drop glue missing")
        code, relocations, symbols, symbol, table = found[start]
        require(table == [VTABLES[start][0][1], 8], "harness future layout")
        target = node.read(start, end - start)
        require(len(code) == len(target), f"{start:#x} length {len(code)}")
        result = compare(code, target, relocations)
        require(result["relocation_qualified"], f"{start:#x} bytes differ outside relocations")
        records.append({"id": f"node115-info-api-i3921-drop-{start:x}", "start": start, "end": end,
                        "harness": which, "symbol": symbol, "harness_vtable_size_align": table, "source_offset": len(blob),
                        "target_sha256": sha(target), "source_body_sha256": sha(code),
                        "relocations": relocations, "relocation_symbols": symbols,
                        "destinations": [start + r["offset"] - r["addend"] + struct.unpack_from("<i", target, r["offset"])[0]
                                         for r in relocations],
                        "comparison": {k: result[k] for k in
                                       ("bytes", "raw_equal_bytes", "relocation_bytes", "raw_equal",
                                        "relocation_qualified")}})
        blob += code
    version = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    return {"work_item": HERE.name, "component": "info-api", "target": {"path": NODE, "sha256": SHA},
            "rustc": version, "build": BUILD, "bodies_sha256": sha(blob),
            "sources": sources(), "records": records}, blob


def check(doc, blob, node):
    require(doc["target"] == {"path": NODE, "sha256": SHA}, "target identity")
    require(sha(blob) == doc["bodies_sha256"], "bodies digest")
    require(doc["sources"] == sources(), "source digests")
    for target, callers in CALLERS.items():
        require(node.calls_to(target) == callers, f"callers of {target:#x}")
    require([(r["start"], r["end"]) for r in doc["records"]] == sorted((s, e) for _, _, s, e in DROPS),
            "claimed FDEs")
    offset, pairs = 0, set()
    for row in doc["records"]:
        start, end = row["start"], row["end"]
        require(node.fdes.get(start) == end, "FDE bounds")
        require(row["source_offset"] == offset, "body offset")
        code, target = blob[offset:offset + end - start], node.read(start, end - start)
        offset += end - start
        require(node_vtables(node, start) == VTABLES[start], "node vtables")
        require(all(v[1:3] == (row["harness_vtable_size_align"][0], 8) for v in VTABLES[start]), "harness layout")
        require(sha(target) == row["target_sha256"] and sha(code) == row["source_body_sha256"], "body digest")
        result = compare(code, target, row["relocations"])
        require(result["relocation_qualified"], "bytes differ outside relocations")
        require(all(result[k] == v for k, v in row["comparison"].items()), "recorded comparison")
        linked = [start + r["offset"] - r["addend"] + struct.unpack_from("<i", target, r["offset"])[0]
                  for r in row["relocations"]]
        require(len(linked) == len(row["relocation_symbols"]), "symbol count")
        require(linked == row["destinations"], f"{start:#x} destinations")
        pairs |= set(zip(row["relocation_symbols"], linked))
    require(len(pairs) == len({s for s, _ in pairs}) == len({d for _, d in pairs}), "one address per symbol")
    require(all(ANCHORS[s] == d for s, d in pairs if s in ANCHORS), "allocator and unwinder anchors")
    require(offset == len(blob), "unclaimed bytes")


def controls(doc, blob, node):
    def flipped(position):
        return blob[:position] + bytes([blob[position] ^ 1]) + blob[position + 1:]

    def edit(change):
        bad = copy.deepcopy(doc)
        change(bad)
        return bad, blob

    def rename(d):
        row = d["records"][0]
        row["relocation_symbols"][row["relocation_symbols"].index("_rjem_sdallocx")] = "_Unwind_Resume"

    cases = {
        "target digest": edit(lambda d: d["target"].update(sha256="0" * 64)),
        "flipped body": (doc, flipped(0)),
        "dropped relocation": edit(lambda d: d["records"][0]["relocations"].pop()),
        "moved relocation": edit(lambda d: d["records"][0]["relocations"][0].update(offset=3)),
        "shortened extent": edit(lambda d: d["records"][0].update(end=d["records"][0]["end"] - 1)),
        "changed source": edit(lambda d: d["sources"].update({next(iter(d["sources"])): "0" * 64})),
        "missing record": edit(lambda d: d["records"].pop()),
        "changed harness future size": edit(lambda d: d["records"][0].update(harness_vtable_size_align=[48, 8])),
        "allocator renamed to unwinder": edit(rename),
    }
    for name, (bad, data) in cases.items():
        try:
            check(bad, data, node)
        except ValueError:
            print("rejected:", name)
        else:
            raise SystemExit("negative control accepted: " + name)
    return len(cases)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--generate", action="store_true")
    parser.add_argument("--rebuild", action="store_true")
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--target-dir", type=Path, default=ROOT / "work/target/info-api-s64d-future-drop")
    args = parser.parse_args()
    args.target_dir = args.target_dir.resolve()
    node = Node()
    if args.generate:
        doc, bodies = generate(node, args.target_dir)
        (HERE / "bodies.bin").write_bytes(bodies)
        (HERE / "records.json").write_text(json.dumps(doc, indent=1) + "\n")
    doc = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_212_2034)
    bodies = (HERE / "bodies.bin").read_bytes()
    check(doc, bodies, node)
    if args.rebuild:
        require(generate(node, args.target_dir) == (doc, bodies), "rebuild differs from the record")
        print("rebuild: identical bodies and records")
    if args.self_test:
        print(f"{controls(doc, bodies, node)} negative controls rejected")
    from byte_progress import load_registry
    windows = [w for w in load_registry(ROOT)["windows"] if w.get("target") == "node115"]
    for start, rows in VTABLES.items():
        for slot, size, _, poll in rows:
            owner = [(w["component"], w["id"]) for w in windows if w["start"] <= poll < w["end"]]
            print("vtable %#x -> drop %#x size %d poll %#x in %s" % (slot, start, size, poll, owner))
    for r in doc["records"]:
        print(f"{r['start']:#x}..{r['end']:#x} {r['harness']}: {r['symbol']}")
    rows = [r["comparison"] for r in doc["records"]]
    print(f"PASS: {len(rows)} FDEs, {sum(r['bytes'] for r in rows)} B compared, "
          f"{sum(r['raw_equal_bytes'] for r in rows)} raw-equal, "
          f"{sum(r['relocation_bytes'] for r in rows)} relocation bytes, 0 other differences")


if __name__ == "__main__":
    main()
