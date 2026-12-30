"""Compare rustc drop glue of the batch-11 info service body and its embedded values with six #115 destructors. Static; runs no node code."""
import argparse
from bisect import bisect_right
from collections import Counter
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
    "batch11": WI + "RE-015-node115-info-api-identity-batch-11/harness",
}
BUILD = ["cargo", "+1.95.0", "rustc", "-p", "mybin", "--bin", "mybin", "--release",
         "--offline", "--locked", "--", "-C", "save-temps"]
DEALLOC, UNWIND = 0x64DF4A0, 0x63F0A50
ANCHORS = {"_rjem_sdallocx": DEALLOC, "_Unwind_Resume": UNWIND}
BATCH11 = ROOT / WI / "RE-015-node115-info-api-identity-batch-11/records.json"
# Pointer slot of the node vtable whose drop entry is the service body destructor, and its poll entry.
SERVICE_VTABLE, SERVICE_POLL = 0x6441E80, 0x29738E0
# Direct call and jmp sites of each destructor, by containing FDE.
CALLERS = {
    0x29E1400: {0x29738E0: 1, 0x2A3A2C0: 4},
    0x29E9B80: {0x29738E0: 2, 0x29EBCA0: 1},
    0x29E9C80: {0x29738E0: 4, 0x29EBCA0: 1},
    0x29EBCA0: {0x2E3ED10: 1},
    0x29EBD90: {0x2969340: 1},
    0x29EC020: {0x297DFE0: 2, 0x2A41780: 1},
}
# Offset of the jump-table lea in the body, and the number of entries.
TABLES = {0x29EBCA0: (0xE, 56)}
GLUE = r"_ZN4core3ptr\d+drop_in_place\$LT\$"
FUTURE = r"\.\.\$u7b\$\$u7b\$closure\$u7d\$\$u7d\$\$GT\$"
DROPS = [
    ("batch11", GLUE + r"myinner\.\.types\.\.Question\$GT\$", 0x29E1400, 0x29E1441),
    ("batch11", GLUE + r"mylib\.\.Service\.\.user_role" + FUTURE, 0x29E9B80, 0x29E9C0A),
    ("batch11", GLUE + r"mylib\.\.Service\.\.auction" + FUTURE, 0x29E9C80, 0x29E9D09),
    ("batch11", GLUE + r"mylib\.\.Service\.\.handle" + FUTURE, 0x29EBCA0, 0x29EBD83),
    ("batch11", GLUE + r"mylib\.\.compute_small_vault_summaries" + FUTURE, 0x29EBD90, 0x29EBE1A),
    ("batch11", GLUE + r"mylib\.\.Snapshot\$GT\$", 0x29EC020, 0x29EC065),
]


def _strict_object_pairs_218_2334(pairs):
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
        self.sites = None

    def read(self, va, size):
        row = next(s for s in self.sections if s["address"] and s["address"] <= va < s["address"] + s["size"])
        offset = row["offset"] + va - row["address"]
        return self.data[offset:offset + size]

    def pointer(self, slot):
        rela = next(s for s in self.sections if s["name"] == ".rela.dyn")
        return next(add for at, info, add in struct.iter_unpack(
            "<QQq", self.data[rela["offset"]:rela["offset"] + rela["size"]]) if at == slot and info == 8)

    def callers(self, target):
        """Direct call and jmp rel32 sites that reach target, counted by containing FDE."""
        if self.sites is None:
            base, code = self.text
            self.sites = {t: [] for t in CALLERS}
            for m in re.finditer(rb"[\xe8\xe9]", code[:-4]):
                to = base + m.start() + 5 + struct.unpack_from("<i", code, m.start() + 1)[0]
                if to in self.sites:
                    self.sites[to].append(base + m.start())
        starts = sorted(self.fdes)
        return dict(Counter(starts[bisect_right(starts, site) - 1] for site in self.sites[target]))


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


def table_offsets(read, start, key):
    """Jump-table targets as offsets from the function start; empty without a table."""
    if key not in TABLES:
        return []
    at, count = TABLES[key]
    lea = read(start + at, 7)
    require(lea[:3] in (b"\x48\x8d\x15", b"\x48\x8d\x0d", b"\x48\x8d\x05"), "table lea")
    table = start + at + 7 + struct.unpack_from("<i", lea, 3)[0]
    rows = struct.unpack(f"<{count}i", read(table, 4 * count))
    return [table + v - start for v in rows]


def linked_tables(binary):
    """Jump-table offsets of the linked glue in the harness binary, by node address."""
    raw = binary.read_bytes()
    rows = sections(raw)

    def read(va, size):
        row = next(s for s in rows if s["address"] and s["address"] <= va < s["address"] + s["size"])
        return raw[row["offset"] + va - row["address"]:row["offset"] + va - row["address"] + size]
    out = {}
    for line in subprocess.run(["nm", binary], capture_output=True, text=True, check=True).stdout.splitlines():
        parts = line.split()
        for _, pattern, key, _ in DROPS:
            if len(parts) == 3 and re.match(pattern, parts[2]):
                table = table_offsets(read, int(parts[0], 16), key)
                require(out.setdefault(key, table) == table, "linked jump tables")
    require(set(out) == {d[2] for d in DROPS}, "linked glue")
    return out


def plain(symbol):
    """Symbol without section prefix, compiler hash and ThinLTO suffix."""
    return re.sub(r"17h[0-9a-f]{16}E(?:[.]llvm[.][0-9]+)?$", "", re.sub(r"^[.]text[.]", "", symbol))


def build(name, target_dir):
    env = dict(os.environ, CARGO_TARGET_DIR=str(target_dir), RUSTFLAGS="--cap-lints=allow")
    for pattern in ("my*", "libmy*"):
        for old in (target_dir / "release/deps").glob(pattern):
            old.unlink()
    harness = ROOT / HARNESSES[name]
    for path in harness.rglob("*.rs"):
        path.touch()
    subprocess.run(BUILD, cwd=harness, env=env, check=True)
    tables = linked_tables(target_dir / "release/mybin")
    found = {}
    for path in sorted((target_dir / "release/deps").glob("mybin-*.o")):
        raw = path.read_bytes()
        if raw[:4] != b"\x7fELF":
            continue
        for names, code, rows in object_functions(raw):
            for which, pattern, start, _ in DROPS:
                if which == name and any(re.match(pattern, n) for n in names):
                    body = (bytes(code), [{"offset": o, "kind": k, "addend": a, "width": 4} for o, k, a in rows],
                            [plain(s) for s in relocation_symbols(raw, names[0])], plain(names[0]), tables[start])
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
        require(table_offsets(node.read, start, start) == table, f"{start:#x} jump table")
        target = node.read(start, end - start)
        require(len(code) == len(target), f"{start:#x} length {len(code)}")
        result = compare(code, target, relocations)
        require(result["relocation_qualified"], f"{start:#x} bytes differ outside relocations")
        records.append({"id": f"node115-info-api-i3921-drop-{start:x}", "start": start, "end": end,
                        "harness": which, "symbol": symbol, "jump_table_offsets": table, "source_offset": len(blob),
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
        require(node.callers(target) == callers, f"callers of {target:#x}")
    require([(r["start"], r["end"]) for r in doc["records"]] == sorted((s, e) for _, _, s, e in DROPS),
            "claimed FDEs")
    require(node.pointer(SERVICE_VTABLE) == 0x29EBCA0 and node.pointer(SERVICE_VTABLE + 24) == SERVICE_POLL,
            "service future vtable")
    # Batch 11 matched the service body; its relocations bind rebuilt symbols to node addresses.
    body = json.loads(BATCH11.read_text())["records"][0]
    target = node.read(body["start"], body["end"] - body["start"])
    bound = {}
    for r, symbol in zip(body["relocations"], body["relocation_symbols"]):
        bound.setdefault(body["start"] + r["offset"] - r["addend"] + struct.unpack_from("<i", target, r["offset"])[0],
                         set()).add(plain(symbol))
    for row in doc["records"]:
        if row["start"] in bound:
            require(bound[row["start"]] == {row["symbol"]}, f"{row['start']:#x} name in the service body")
    offset, pairs = 0, set()
    for row in doc["records"]:
        start, end = row["start"], row["end"]
        require(node.fdes.get(start) == end, "FDE bounds")
        require(row["source_offset"] == offset, "body offset")
        code, target = blob[offset:offset + end - start], node.read(start, end - start)
        offset += end - start
        require(table_offsets(node.read, start, start) == row["jump_table_offsets"], "jump table")
        require(all(0 <= o < end - start for o in row["jump_table_offsets"]), "table inside the FDE")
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
    names = {r["symbol"]: r["start"] for r in doc["records"]}
    require(all(names[s] == d for s, d in pairs if s in names), "calls between the six destructors")
    require(all(bound[d] == {s} for s, d in pairs if d in bound and not s.startswith(".")),
            "callees named as in the service body")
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
        "changed jump-table entry": edit(lambda d: d["records"][3]["jump_table_offsets"].__setitem__(3, 0x1e)),
        "service drop renamed": edit(lambda d: d["records"][1].update(symbol=d["records"][2]["symbol"])),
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
    parser.add_argument("--target-dir", type=Path, default=ROOT / "work/target/info-api-service-future-drops")
    args = parser.parse_args()
    args.target_dir = args.target_dir.resolve()
    node = Node()
    if args.generate:
        doc, bodies = generate(node, args.target_dir)
        (HERE / "bodies.bin").write_bytes(bodies)
        (HERE / "records.json").write_text(json.dumps(doc, indent=1) + "\n")
    doc = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_218_2334)
    bodies = (HERE / "bodies.bin").read_bytes()
    check(doc, bodies, node)
    if args.rebuild:
        require(generate(node, args.target_dir) == (doc, bodies), "rebuild differs from the record")
        print("rebuild: identical bodies and records")
    if args.self_test:
        print(f"{controls(doc, bodies, node)} negative controls rejected")
    for r in doc["records"]:
        print(f"{r['start']:#x}..{r['end']:#x} {r['harness']}: {r['symbol']}")
    rows = [r["comparison"] for r in doc["records"]]
    print(f"PASS: {len(rows)} FDEs, {sum(r['bytes'] for r in rows)} B compared, "
          f"{sum(r['raw_equal_bytes'] for r in rows)} raw-equal, "
          f"{sum(r['relocation_bytes'] for r in rows)} relocation bytes, 0 other differences")


if __name__ == "__main__":
    main()
