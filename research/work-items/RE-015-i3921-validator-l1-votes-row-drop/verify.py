"""Match the validatorL1Votes row destructor below the info reply selector, by the selector walk. Static; runs no node code."""
import argparse
from collections import deque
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
HARNESS = "research/work-items/RE-015-i3921-validator-l1-votes-row-drop/harness"
BUILD = ["cargo", "+1.95.0", "rustc", "-p", "mybin", "--bin", "mybin", "--release",
         "--offline", "--locked", "--", "-C", "save-temps"]
ANCHORS = {"_rjem_sdallocx": 0x64DF4A0, "_Unwind_Resume": 0x63F0A50}
SELECTOR, ROOT_SYMBOL = 0x2F00C30, "_ZN10info_reply12InfoResponse5reply17h"
# Slot that holds the selector address, and the call site that reads it.
SLOT, SLOT_CALL = 0x64E8930, 0x2E404CB
# Offset of the jump-table lea in the selector, and the number of entries.
TABLE_LEA, ARMS = 0x22, 55
# Claimed FDE: the validatorL1Votes row destructor. The walk reaches it from the selector through the
# Vec destructor VEC_DROP, which the foundation registry already holds (RE-001-node115-foundation-vec-drop-variants).
CLAIMS = [0x2EE8D20]
VEC_DROP = 0x2F02100
# The row destructor switches over the vote action through a 12-entry table loaded at this offset.
ROW_SYMBOL, ROW_TABLE_LEA, ROW_ARMS = "_ZN4core3ptr55drop_in_place$LT$info_reply..types..ValidatorL1Vote$GT$17h", 0x74, 12


def _strict_object_pairs_223_0204(pairs):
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


# Sources the harness includes by path from the vote-ordering packet; they are digested with the harness.
SHARED = ["research/work-items/RE-001-node115-alt-vote-ordering/" + f for f in (
    "src/action.rs", "src/l1_map.rs", "base-types/Cargo.toml", "base-types/src/lib.rs")]


def sources():
    files = [p for p in sorted((ROOT / HARNESS).rglob("*"))
             if p.is_file() and (p.suffix in (".rs", ".toml") or p.name == "Cargo.lock")]
    return {str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in files + [ROOT / f for f in SHARED]}


def destinations(start, target, relocations):
    return [start + r["offset"] - r["addend"] + struct.unpack_from("<i", target, r["offset"])[0]
            for r in relocations]


class Node:
    def __init__(self):
        self.data = (ROOT / NODE).read_bytes()
        require(sha(self.data) == SHA, "target digest")
        self.sections = sections(self.data)
        self.fdes = {r["start"]: r["end"] for r in eh_frame_records(self.data)[1]}

    def read(self, va, size):
        row = next(s for s in self.sections if s["address"] and s["address"] <= va < s["address"] + s["size"])
        offset = row["offset"] + va - row["address"]
        return self.data[offset:offset + size]

    def pointer(self, slot):
        rela = next(s for s in self.sections if s["name"] == ".rela.dyn")
        return next(add for at, info, add in struct.iter_unpack(
            "<QQq", self.data[rela["offset"]:rela["offset"] + rela["size"]]) if at == slot and info == 8)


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
    names = []
    for _, info, _ in sorted(struct.unpack_from("<QQq", raw, at) for at in range(rela[4], rela[4] + rela[5], 24)):
        row = symbols[info >> 32]
        names.append(text(strings + row[0]) if row[0] else text(shstr + headers[row[3]][0]).removeprefix(".text."))
    return names


def table_offsets(read, start, at=TABLE_LEA, arms=ARMS):
    """Jump-table targets of a function as offsets from its start (the selector by default)."""
    lea = read(start + at, 7)
    require(lea[:3] == b"\x48\x8d\x05", "table lea")
    table = start + at + 7 + struct.unpack_from("<i", lea, 3)[0]
    return [table + v - start for v in struct.unpack(f"<{arms}i", read(table, 4 * arms))]


def linked_table(binary):
    """The same offsets in the linked harness binary."""
    raw = binary.read_bytes()
    rows = sections(raw)

    def read(va, size):
        row = next(s for s in rows if s["address"] and s["address"] <= va < s["address"] + s["size"])
        return raw[row["offset"] + va - row["address"]:row["offset"] + va - row["address"] + size]
    lines = subprocess.run(["nm", binary], capture_output=True, text=True, check=True).stdout.splitlines()
    start, = [int(line.split()[0], 16) for line in lines if line.split()[-1].startswith(ROOT_SYMBOL)]
    row, = [int(line.split()[0], 16) for line in lines if line.split()[-1].startswith(ROW_SYMBOL)]
    return table_offsets(read, start), table_offsets(read, row, ROW_TABLE_LEA, ROW_ARMS)


def label(symbol, home):
    """Symbol and the codegen unit that defines it; units can hold their own copies of one function."""
    unit = re.search(r"[.](\w+)[.][0-9a-f]+(-cgu[.][0-9]+)[.]", home or "")
    return re.sub(r"[.]llvm[.][0-9]+$", ".llvm", symbol) + (f" in {unit[1]}{unit[2]}" if unit else "")


def build(target_dir):
    for pattern in ("mybin*", "*info_reply*"):
        for old in (target_dir / "release/deps").glob(pattern):
            old.unlink()
    for path in (ROOT / HARNESS).rglob("*.rs"):
        path.touch()
    env = dict(os.environ, CARGO_TARGET_DIR=str(target_dir), RUSTFLAGS="--cap-lints=allow")
    subprocess.run(BUILD, cwd=ROOT / HARNESS, env=env, check=True)
    objects = dict()
    for path in sorted((target_dir / "release/deps").glob("mybin-*.o")):
        raw = path.read_bytes()
        if raw[:4] == b"\x7fELF":
            objects[path.name] = (raw, {n: (bytes(code), rows) for names, code, rows in object_functions(raw)
                                        for n in names})
    return objects, linked_table(target_dir / "release/mybin")


def generate(node, target_dir):
    """Walk the rebuilt call tree and the node call tree together, starting at the selector."""
    objects, (table, row_table) = build(target_dir)
    require(table_offsets(node.read, SELECTOR) == table, "selector jump table")
    require(table_offsets(node.read, CLAIMS[0], ROW_TABLE_LEA, ROW_ARMS) == row_table, "row jump table")
    home, symbol = next((o, n) for o, (_, f) in objects.items() for n in f if n.startswith(ROOT_SYMBOL))
    queue, seen, found, stopped = deque([SELECTOR]), dict([(SELECTOR, (home, symbol))]), dict(), []
    folded = dict()
    while queue:
        start = queue.popleft()
        home, symbol = seen[start]
        raw, functions = objects[home]
        code, rows = functions[symbol]
        relocations = [dict(offset=o, kind=k, addend=a, width=4) for o, k, a in rows]
        target = node.read(start, node.fdes[start] - start)
        if len(code) != len(target) or not compare(code, target, relocations)["relocation_qualified"]:
            stopped.append(start)
            continue
        names = relocation_symbols(raw, symbol) if rows else []
        homes = [home if n in functions else next((o for o, (_, f) in objects.items() if n in f), None) for n in names]
        found[start] = (code, relocations, [label(n, o) for n, o in zip(names, homes)], label(symbol, home))
        for name, where, to in zip(names, homes, destinations(start, target, relocations)):
            if where and to in node.fdes:
                if to not in seen:
                    queue.append(to)
                if seen.setdefault(to, (where, name)) != (where, name):
                    # A second rebuilt symbol for one node body. It is recorded and not followed.
                    folded.setdefault(to, set()).add(label(name, where))
    require(len(set(seen.values())) == len(seen), "one address per body")
    print("also equal, not claimed:", *(hex(a) for a in sorted(set(found) - set(CLAIMS))))
    print("reached, different code:", *(hex(a) for a in sorted(stopped)))
    print("node bodies reached by a second rebuilt symbol:", *(hex(a) for a in sorted(folded)))
    require(VEC_DROP in found and all(start in found for start in CLAIMS), "row destructor path")
    require(not set(folded) & (set(CLAIMS) | set(d for s in CLAIMS for d in destinations(
        s, node.read(s, len(found[s][0])), found[s][1]))), "claimed code meets a folded body")
    walk = dict(equal=[f"{a:#x}" for a in sorted(found)], different=[f"{a:#x}" for a in sorted(stopped)],
                folded={f"{a:#x}": sorted(v | {label(seen[a][1], seen[a][0])}) for a, v in sorted(folded.items())},
                vec_drop=dict(start=f"{VEC_DROP:#x}", symbol=found[VEC_DROP][3],
                              calls=found[VEC_DROP][2]))
    records, blob = [], b""
    for start in CLAIMS:
        require(start in found, f"{start:#x} not reached with equal code")
        code, relocations, names, symbol = found[start]
        target = node.read(start, len(code))
        result = compare(code, target, relocations)
        records.append(dict(
            id=f"node115-info-api-i3921-vl1-row-{start:x}", start=start, end=start + len(code),
            symbol=symbol, source_offset=len(blob), target_sha256=sha(target), source_body_sha256=sha(code),
            relocations=relocations, relocation_symbols=names,
            destinations=destinations(start, target, relocations),
            comparison=dict((k, result[k]) for k in ("bytes", "raw_equal_bytes", "relocation_bytes", "raw_equal",
                                                     "relocation_qualified"))))
        blob += code
    version = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    return dict(work_item=HERE.name, component="info-api", target=dict(path=NODE, sha256=SHA), rustc=version,
                build=BUILD, bodies_sha256=sha(blob), jump_table_offsets=table,
                row_jump_table_offsets=row_table, sources=sources(),
                walk=walk, records=records), blob


def check(doc, blob, node):
    require(doc["target"] == dict(path=NODE, sha256=SHA), "target identity")
    require(sha(blob) == doc["bodies_sha256"], "bodies digest")
    require(doc["sources"] == sources(), "source digests")
    require([r["start"] for r in doc["records"]] == CLAIMS, "claimed FDEs")
    require(node.pointer(SLOT) == SELECTOR, "selector slot")
    call = node.read(SLOT_CALL, 6)
    require(call[:2] == b"\xff\x15" and SLOT_CALL + 6 + struct.unpack_from("<i", call, 2)[0] == SLOT, "selector call")
    table = table_offsets(node.read, SELECTOR)
    require(doc["jump_table_offsets"] == table, "jump table")
    # The Vec destructor steps 0xe0-byte rows and calls the claimed row destructor on the normal and unwind paths.
    require(node.read(VEC_DROP + 0x26, 7) == bytes.fromhex("4c8da7e0000000"), "row stride")
    for at in (VEC_DROP + 0x30, VEC_DROP + 0x90):
        call = node.read(at, 5)
        require(call[0] == 0xE8 and at + 5 + struct.unpack_from("<i", call, 1)[0] == CLAIMS[0], "row destructor call")
    walk = doc["walk"]
    require(walk["vec_drop"]["start"] == f"{VEC_DROP:#x}" and f"{VEC_DROP:#x}" in walk["equal"], "walk path")
    require([r["symbol"] for r in doc["records"]] == walk["vec_drop"]["calls"][:1], "row destructor symbol")
    require(all(0 <= o < node.fdes[SELECTOR] - SELECTOR for o in table), "table range")
    row_table = table_offsets(node.read, CLAIMS[0], ROW_TABLE_LEA, ROW_ARMS)
    require(doc["row_jump_table_offsets"] == row_table, "row jump table")
    require(all(0 <= o < node.fdes[CLAIMS[0]] - CLAIMS[0] for o in row_table), "row table range")
    offset, pairs, names = 0, set(), dict()
    for row in doc["records"]:
        start, end = row["start"], row["end"]
        require(node.fdes.get(start) == end, "FDE bounds")
        require(row["source_offset"] == offset, "body offset")
        code, target = blob[offset:offset + end - start], node.read(start, end - start)
        offset += end - start
        require(sha(target) == row["target_sha256"] and sha(code) == row["source_body_sha256"], "body digest")
        result = compare(code, target, row["relocations"])
        require(result["relocation_qualified"], "bytes differ outside relocations")
        require(all(result[k] == v for k, v in row["comparison"].items()), "recorded comparison")
        linked = destinations(start, target, row["relocations"])
        require(len(linked) == len(row["relocation_symbols"]), "symbol count")
        require(linked == row["destinations"], f"{start:#x} destinations")
        pairs |= set((s, d) for s, d in zip(row["relocation_symbols"], linked) if not s.startswith("."))
        names[row["symbol"]] = start
    require(offset == len(blob), "unclaimed bytes")
    require(len(pairs) == len(set(s for s, _ in pairs)) == len(set(d for _, d in pairs)), "one address per symbol")
    require(all(ANCHORS[s] == d for s, d in pairs if s in ANCHORS), "allocator and unwinder anchors")
    require(all(names[s] == d for s, d in pairs if s in names), "calls between claimed functions")


def controls(doc, blob, node):
    def edit(change):
        bad = copy.deepcopy(doc)
        change(bad)
        return bad, blob

    def rename(d):
        row = next(r for r in d["records"] if "_rjem_sdallocx" in r["relocation_symbols"])
        row["relocation_symbols"][row["relocation_symbols"].index("_rjem_sdallocx")] = "_Unwind_Resume"

    def redirect(d):
        d["records"][0]["destinations"][0] += 0x10

    cases = dict([
        ("target digest", edit(lambda d: d["target"].update(sha256="0" * 64))),
        ("flipped body", (doc, bytes([blob[0] ^ 1]) + blob[1:])),
        ("dropped relocation", edit(lambda d: d["records"][0]["relocations"].pop())),
        ("moved relocation", edit(lambda d: d["records"][0]["relocations"][0].update(offset=3))),
        ("shortened extent", edit(lambda d: d["records"][0].update(end=d["records"][0]["end"] - 1))),
        ("changed source", edit(lambda d: d["sources"].__setitem__(next(iter(d["sources"])), "0" * 64))),
        ("missing record", edit(lambda d: d["records"].pop())),
        ("changed jump-table entry", edit(lambda d: d["jump_table_offsets"].__setitem__(3, 0x32))),
        ("changed row jump-table entry", edit(lambda d: d["row_jump_table_offsets"].__setitem__(2, 0x1))),
        ("Vec destructor left out of the walk", edit(lambda d: d["walk"]["equal"].remove(f"{VEC_DROP:#x}"))),
        ("relocation destination moved", edit(redirect)),
        ("allocator renamed to unwinder", edit(rename)),
    ])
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
    parser.add_argument("--target-dir", type=Path, default=ROOT / "work/target/vl1")
    args = parser.parse_args()
    args.target_dir = args.target_dir.resolve()
    node = Node()
    if args.generate:
        doc, bodies = generate(node, args.target_dir)
        (HERE / "bodies.bin").write_bytes(bodies)
        (HERE / "records.json").write_text(json.dumps(doc, indent=1) + "\n")
    doc = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_223_0204)
    bodies = (HERE / "bodies.bin").read_bytes()
    check(doc, bodies, node)
    if args.rebuild:
        require(generate(node, args.target_dir) == (doc, bodies), "rebuild differs from the record")
        print("rebuild: identical bodies and records")
    if args.self_test:
        print(controls(doc, bodies, node), "negative controls rejected")
    for r in doc["records"]:
        print(hex(r["start"]) + ".." + hex(r["end"]), r["symbol"])
    rows = [r["comparison"] for r in doc["records"]]
    total = [sum(r[k] for r in rows) for k in ("bytes", "raw_equal_bytes", "relocation_bytes")]
    print("PASS:", len(rows), "FDEs, %d B compared, %d raw-equal, %d relocation bytes," % tuple(total),
          "0 other differences")


if __name__ == "__main__":
    main()
