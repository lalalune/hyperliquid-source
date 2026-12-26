"""Compare the jump tables of four l1-shared windows with tables linked from committed rebuild sources.

Static analysis only: node 115 is read as data and never run. The probes are built from the
committed sources of two earlier packets and are not run either.

  python3 research/work-items/RE-001-i3914-l1-shared-jump-tables/verify.py           check records.json
  python3 research/work-items/RE-001-i3914-l1-shared-jump-tables/verify.py --write   regenerate it
"""
import argparse, hashlib, json, re, struct, subprocess, sys, tempfile
from pathlib import Path

import capstone
from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
TARGET = ROOT / "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
STD_LOGIC = ROOT / "research/work-items/RE-010-node115-action-logic-byte-matches/std_logic"
E2 = ROOT / "research/work-items/RE-007-node115-stream-e2-logic-byte-matches/lib.rs"
FLAGS = ["--edition=2021", "-C", "opt-level=3", "-C", "overflow-checks=yes"]

FUNCTIONS = [
    dict(name="ChainExt::chain_config", window="node115-fp-w8-l1-shared-46f3fc0", start=0x46F3FC0, size=240,
         entries=4, probe="std_logic", symbol="e2b_chain_ext_config"),
    dict(name="NodeRole Display::fmt", window="node115-fp-w4-1553730", start=0x1553730, size=106,
         entries=4, probe="e2", symbol="l1_shared_node_role_fmt_display"),
    dict(name="NodeRole visit_str", window="node115-fp-w4-1543ce0", start=0x1543CE0, size=234,
         entries=22, probe="e2", symbol="l1_shared_node_role_4_visit_str"),
    dict(name="NodeRole visit_str", window="node115-fp-w4-57c3c90", start=0x57C3C90, size=234,
         entries=22, probe="e2", symbol="l1_shared_node_role_4_visit_str"),
]
ELSEWHERE = {
    "research/work-items/RE-008-alt-global-votes/census.json": [0x1B3E730, 0x30D1C60, 0x4975380, 0x27409A0, 0x41FC6D0, 0x4D62170],
}
RIP = re.compile(r"\[rip ([+-]) (0x[0-9a-f]+)\]")


class Image:
    def __init__(self, path):
        self.data = Path(path).read_bytes()
        with open(path, "rb") as f:
            elf = ELFFile(f)
            self.segments = [(s["p_vaddr"], s["p_offset"], s["p_filesz"]) for s in elf.iter_segments()
                             if s["p_type"] == "PT_LOAD"]
            symtab = elf.get_section_by_name(".symtab")
            self.symbols = [(s.name, s["st_value"], s["st_size"]) for s in symtab.iter_symbols()] if symtab else []

    def read(self, va, n):
        for v, o, z in self.segments:
            if v <= va and va + n <= v + z:
                return self.data[o + va - v:o + va - v + n]
        raise ValueError(f"{va:#x} is not in a loaded segment")

    def symbol(self, part):
        hits = [(v, z) for name, v, z in self.symbols if part in name and z]
        if len(hits) != 1:
            raise ValueError(f"{part}: {len(hits)} symbols")
        return hits[0]


def tables(image, start, size, entries):
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    code = list(cs.disasm_lite(image.read(start, size), start))
    if sum(z for _, z, _, _ in code) != size:
        raise ValueError(f"{start:#x}: body does not decode to its full length")
    bounds = {a - start for a, _, _, _ in code}
    found = []
    for i, (a, z, m, op) in enumerate(code):
        if m != "jmp" or op.startswith("0x") or "[" in op:
            continue
        base = None
        for b, y, n, p in reversed(code[max(0, i - 10):i]):
            hit = RIP.search(p)
            if n == "lea" and hit:
                base = b + y + (int(hit[2], 16) if hit[1] == "+" else -int(hit[2], 16))
                break
        if base is None:
            raise ValueError(f"{a:#x}: indirect jump without a table address")
        arms = [base + x - start for x in struct.unpack(f"<{entries}i", image.read(base, 4 * entries))]
        if not all(x in bounds for x in arms):
            raise ValueError(f"{a:#x}: an arm is not an instruction boundary")
        found.append(dict(jump=a - start, table=base, arms=arms))
    return found


def build(tmp):
    lib = tmp / "libe2b_lib.rlib"
    run = lambda args: subprocess.run(["rustc", "+1.95.0"] + args, cwd=tmp, check=True, capture_output=True)
    run(FLAGS + ["--crate-name", "e2b_lib", "--crate-type=lib", "-C", "lto=thin", str(STD_LOGIC / "e2b_lib.rs"), "-o", str(lib)])
    run(FLAGS + ["--crate-name", "action_logic_std", "--extern", f"e2b_lib={lib}", "-C", "lto=thin",
                 str(STD_LOGIC / "main.rs"), "-o", str(tmp / "std_logic")])
    run(FLAGS + ["--crate-type=rlib", "--crate-name=node115_stream_e2_logic_byte_matches", "--emit=obj",
                 "-o", str(tmp / "e2.o"), str(E2)])
    subprocess.run(["cc", "-shared", "-nostdlib", "-Wl,--unresolved-symbols=ignore-all", "-o", str(tmp / "e2"),
                    str(tmp / "e2.o")], check=True, capture_output=True)
    return {name: Image(tmp / name) for name in ("std_logic", "e2")}


def compare(target, probes):
    rows = []
    for f in FUNCTIONS:
        want = tables(target, f["start"], f["size"], f["entries"])
        at, size = probes[f["probe"]].symbol(f["symbol"])
        if size != f["size"]:
            raise ValueError(f"{f['symbol']}: probe size {size}, target {f['size']}")
        have = tables(probes[f["probe"]], at, size, f["entries"])
        rows.append(dict(name=f["name"], window=f["window"], start=hex(f["start"]), size=f["size"],
                         target_tables=[dict(t, table=hex(t["table"])) for t in want],
                         probe=f["probe"], symbol=f["symbol"],
                         probe_tables=[dict(jump=t["jump"], arms=t["arms"]) for t in have],
                         equal=[(t["jump"], t["arms"]) for t in want] == [(t["jump"], t["arms"]) for t in have]))
    return rows


def controls(target, rows):
    rejected = 0
    for row in rows:
        f = next(x for x in FUNCTIONS if hex(x["start"]) == row["start"])
        base = int(row["target_tables"][0]["table"], 16)
        here = None
        for v, o, z in target.segments:
            if v <= base < v + z:
                here = o + base - v
        saved = target.data
        try:
            first, second = target.data[here:here + 4], target.data[here + 4:here + 8]
            target.data = saved[:here] + second + first + saved[here + 8:]
            arms = [t["arms"] for t in tables(target, f["start"], f["size"], f["entries"])]
            rejected += arms != [t["arms"] for t in row["probe_tables"]]
        except ValueError:
            rejected += 1
        finally:
            target.data = saved
    return rejected


EXPECTED_OFFLINE_LOG_EXACT = ['$ python3 research/work-items/RE-001-i3914-l1-shared-jump-tables/verify.py', '0x46f3fc0 ChainExt::chain_config: 1 table, 4 arms, equal=True', '0x1553730 NodeRole Display::fmt: 1 table, 4 arms, equal=True', '0x1543ce0 NodeRole visit_str: 1 table, 22 arms, equal=True', '0x57c3c90 NodeRole visit_str: 1 table, 22 arms, equal=True', "jump-table operands checked by research/work-items/RE-008-alt-global-votes/census.json: {'0x1b3e730': 4, '0x30d1c60': 4, '0x4975380': 4, '0x27409a0': 1, '0x41fc6d0': 1, '0x4d62170': 1}", 'controls rejected 4/4', '', '$ python3 -m unittest -v tests.test_l1_shared_jump_tables_115', 'test_rebuilt_tables_are_equal (tests.test_l1_shared_jump_tables_115.L1SharedJumpTables115.test_rebuilt_tables_are_equal) ... ok', 'test_swapped_arms_are_rejected (tests.test_l1_shared_jump_tables_115.L1SharedJumpTables115.test_swapped_arms_are_rejected) ... ok', 'test_target_tables_match_records (tests.test_l1_shared_jump_tables_115.L1SharedJumpTables115.test_target_tables_match_records) ... ok', '', '----------------------------------------------------------------------', 'Ran 3 tests in 10.802s', '', 'OK']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    if hashlib.sha256(TARGET.read_bytes()).hexdigest() != SHA:
        raise ValueError("target is not node 115")
    target = Image(TARGET)
    with tempfile.TemporaryDirectory(prefix="l1_shared_jt_") as td:
        rows = compare(target, build(Path(td)))
    census = {}
    for path, starts in ELSEWHERE.items():
        kept = {w["start"]: w["operands"].get("jump-table", 0) for w in json.loads((ROOT / path).read_text())["windows"]}
        census[path] = {hex(s): kept[s] for s in starts}
    rustc = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    live = dict(schema_version=1, issue=3914, target_sha256=SHA, rustc=rustc, functions=rows,
                checked_by_census=census, controls_rejected=controls(target, rows))
    path = PACKET / "records.json"
    if args.write:
        path.write_text(json.dumps(live, indent=1) + "\n")
    kept = json.loads(path.read_text())
    if kept != live:
        raise ValueError("records.json differs from the rebuild")
    for row in rows:
        arms = sum(len(t["arms"]) for t in row["target_tables"])
        print(f"{row['start']} {row['name']}: {len(row['target_tables'])} table, {arms} arms, equal={row['equal']}")
    for path, rows2 in census.items():
        print(f"jump-table operands checked by {path}: {rows2}")
    print(f"controls rejected {live['controls_rejected']}/{len(rows)}")
    if not all(r["equal"] for r in rows) or live["controls_rejected"] != len(rows):
        raise ValueError("a table differs or a control was accepted")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, subprocess.CalledProcessError) as error:
        print(f"verify: {error}", file=sys.stderr)
        sys.exit(1)
