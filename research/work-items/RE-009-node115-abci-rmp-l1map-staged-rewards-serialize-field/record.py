"""Static RE-009 comparison for the rmp_serde serialize_field helper for the L1Map field validator_to_staged_rewards at 0x56789c0, 280 B.

The body writes the constant 27-byte key validator_to_staged_rewards, builds the 9-word L1Map pair iterator over 32-byte
rows and calls rmp collect_seq 0x52bd960. It is called once, from the staking struct writer 0x56751e0 (abci window).
0x52bd960 has the same size and the same direct call destinations as the L1Map<Address, u64> row collect_seq 0x52d3e50
(record.py checks this), so the rows serialize as (Address, u64); a distinct 20-byte key newtype (Validator) gives the
separate monomorph with a constant key. The probe is the quote_token_to_status packet workspace with the last field of its
two six-field structs changed to validator_to_staged_rewards: L1Map<Validator, u64>. Nothing executes the node binary.
"""
import argparse
import capstone
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-009-node115-abci-maintenance-identity"))
sys.path.insert(0, str(HERE.parents[2] / "tools"))
import byte_progress
import elf_index
from dispatch import ROOT, Target, compare, mutations, require, sha

_spec = importlib.util.spec_from_file_location(
    "writer_record", HERE.parent / "RE-009-node115-abci-state-writer-copies" / "record.py")
_writer = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_writer)
functions, resolve, call_sites = _writer.functions, _writer.resolve, _writer.call_sites
_pspec = importlib.util.spec_from_file_location(
    "ptc_record", HERE.parent / "RE-009-node115-abci-atomic-ptc-rmp-serialize" / "record.py")
_ptc = importlib.util.module_from_spec(_pspec)
_pspec.loader.exec_module(_ptc)
call_sites, abci_chain = _ptc.call_sites, _ptc.abci_chain

PROBE = HERE / "probe"
TOKEN = "SerializeStruct$GT$15serialize_field17h"
UNITS = tuple(("rmp_l1map_staged_rewards_serialize_field_%x" % a, a, TOKEN) for a in (0x56789C0,))
COPIES = None
ROW_LITERALS = []
U64_ROW_COLLECT_SEQ = 0x52D3E50


def _ptc_callees(target, addr):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    body = target.body(addr)
    return [int(i.op_str, 16) for i in md.disasm(body, addr) if i.mnemonic in ("call", "jmp")
            and i.op_str.startswith("0x") and not addr <= int(i.op_str, 16) < addr + len(body)]
CALLEES = dict([("3str9write_str17h", "rmp str writer"), ("11collect_seq17h", "rmp collect_seq over the L1Map pair iterator")])
KEYS = (b"validator_to_staged_rewards",)
CONTROLS = dict([
    ("Serialize passes the bare two-variant iterator to collect_seq, without the IterWrap newtype",
     [("s.collect_seq(IterWrap(self.iter()))", "s.collect_seq(self.iter())")]),
    ("validator_to_staged_rewards rows L1Map<u32, u64> (16-byte rows)",
     [("validator_to_staged_rewards: L1Map<Validator, u64>", "validator_to_staged_rewards: L1Map<u32, u64>")]),
])


def build(out, probe=PROBE):
    target = out / "target"
    env = dict(os.environ, RUSTFLAGS="-Csave-temps")
    subprocess.run(["cargo", "+1.95.0", "fetch", "--locked", "--manifest-path", str(probe / "Cargo.toml")],
                   cwd=ROOT, env=env, check=True)
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--locked", "--offline", "-j8", "--manifest-path",
                    str(probe / "Cargo.toml"), "--target-dir", str(target)], cwd=ROOT, env=env, check=True)
    return sorted((target / "release/deps").glob("app-*.rcgu.o"))


def bind(target, start, native, fields):
    rows = resolve(target, start, native, fields)
    for row in rows:
        dest = int(row["destination"], 16)
        role = [v for k, v in CALLEES.items() if k in row["source_symbol"]]
        if role:
            require(len(role) == 1 and len(target.body(dest)) > 0, row)
            row["callee"] = role[0]
            row["callee_body_bytes"] = len(target.body(dest))
            continue
        key = [k for k in KEYS if target.read(dest, len(k)) == k]
        require(len(key) == 1, row)
        row["rodata"] = key[0].decode()
    require([r["rodata"] for r in rows if "rodata" in r] == ["validator_to_staged_rewards"], "key")
    require(sorted(set(r["callee"] for r in rows if "callee" in r)) == sorted(CALLEES.values()), "callees")
    return rows


def row_literals(target, start):
    """Constant str literals (lea rsi rip + mov edx imm before a call) passed by a collect_seq body, sorted."""
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    ins = list(md.disasm(target.body(start), start))
    out = []
    for k, i in enumerate(ins):
        if i.mnemonic != "call":
            continue
        lea = [x for x in ins[max(0, k - 4):k] if x.mnemonic == "lea" and x.op_str.startswith("rsi, [rip")]
        mov = [x for x in ins[max(0, k - 4):k] if x.mnemonic == "mov" and x.op_str.startswith("edx, ")]
        if lea and mov:
            a = lea[-1].address + lea[-1].size + int(lea[-1].op_str.split("rip ")[1].rstrip("]").replace(" ", ""), 16)
            out.append(target.read(a, int(mov[-1].op_str.split(", ")[1], 16)).decode())
    return sorted(out)


def census(target, body, relocs):
    _, ents = elf_index.unwind_index(target.data)
    return [hex(e["start"]) for e in ents if len(target.body(e["start"])) == len(body)
            and compare(body, target.body(e["start"]), relocs)["relocation_qualified"]]


def rmp_only(found):
    return [f for f in found if any("collect_seq" in ref for _, ref in f[2])]


def controls(out, native):
    rows = []
    for n, (label, pairs) in enumerate(CONTROLS.items()):
        probe = out / ("control%d" % n)
        shutil.copytree(PROBE, probe, ignore=shutil.ignore_patterns("target"), dirs_exist_ok=True)
        text = (PROBE / "app/src/main.rs").read_text()
        for o, r in pairs:
            require(o in text, label)
            text = text.replace(o, r)
        (probe / "app/src/main.rs").write_text(text)
        found = [f for f in rmp_only(functions(build(probe, probe), UNITS[0][2])) if f[2] and any("collect_seq" in x for _, x in f[2]) and len(f[1]) != 271]
        sizes = [len(b) for _, b, _ in found]
        require(sizes, "control built no rmp serializer: " + label)
        qual = any(len(b) == len(native) and compare(b, native, [r for r, _ in f])["relocation_qualified"]
                   for _, b, f in found)
        print("control", label, sizes, "relocation_qualified", qual)
        require(not qual, label)
        rows.append(dict(control=label, body_bytes=sizes, relocation_qualified=qual))
    return rows


def audit(out, write):
    target = Target()
    print("node #115", sha(target.data))
    paths = build(out / "main")
    records, blob, cens = [], b"", {}
    for role, start, token in UNITS:
        (name, body, fields), = [f for f in rmp_only(functions(paths, token)) if len(f[1]) == 280]
        native = target.body(start)
        relocs = [r for r, _ in fields]
        require(len(native) == len(body), "size %x" % start)
        comparison = compare(body, native, relocs)
        require(comparison["relocation_qualified"], "not qualified %x" % start)
        mutations(target, start, body, native, relocs)
        print(hex(start), role, name, len(body), {k: v for k, v in comparison.items() if not isinstance(v, list)})
        links = bind(target, start, native, fields)
        for row in links:
            print("  link", row["offset"], row["source_symbol"], row["destination"])
        sites = [hex(s) for s in call_sites(target, start)]
        windows = byte_progress.load_registry(ROOT)["windows"]
        inside = [[w["id"] for w in windows if w["start"] <= int(x, 16) < w["end"]] for x in sites]
        print("  call sites", list(zip(sites, inside)))
        cens[role] = census(target, body, relocs)
        print("  census", len(body), cens[role])
        require(COPIES is None or cens[role] == COPIES, "census %x" % start)
        owners = abci_chain(target, start, windows)
        print("  caller chain", [(p["path"], p["site"], [i for i, _ in p["windows"]]) for p in owners])
        seq = [int(r["destination"], 16) for r in links if r.get("callee", "").startswith("rmp collect_seq")]
        require(len(seq) == 1, "collect_seq %x" % start)
        rowlits = row_literals(target, seq[0])
        print("  collect_seq", hex(seq[0]), len(target.body(seq[0])), "B, str literals", rowlits)
        require(rowlits == ROW_LITERALS, "row literals %x" % start)
        mine = sorted(set(hex(x) for x in _ptc_callees(target, seq[0])))
        u64row = sorted(set(hex(x) for x in _ptc_callees(target, U64_ROW_COLLECT_SEQ)))
        print("  collect_seq direct callees", mine, "u64-row collect_seq", hex(U64_ROW_COLLECT_SEQ), "equal", mine == u64row)
        require(mine == u64row and len(target.body(seq[0])) == len(target.body(U64_ROW_COLLECT_SEQ)), "row callees")
        records.append(dict(role=role, symbol=name, start=start, end=start + len(native),
                            target_body_sha256=sha(native), source_offset=len(blob), source_length=len(body),
                            source_body_sha256=sha(body), relocations=relocs, comparison=comparison, links=links,
                            call_sites=sites, caller_windows=inside, caller_chain=owners,
                            collect_seq=hex(seq[0]), collect_seq_bytes=len(target.body(seq[0])), row_literals=rowlits,
                            collect_seq_callees=mine, u64_row_collect_seq_callees_equal=mine == u64row))
        blob += body
    result = dict(target_sha256=sha(target.data), records=records, census=cens,
                  controls=controls(out, target.body(0x56789C0)))
    for fname, data in (("bodies.bin", blob), ("compiled.json", (json.dumps(result, indent=2) + "\n").encode())):
        path = HERE / fname
        if write:
            path.write_bytes(data)
        require(path.read_bytes() == data, fname)
        print(fname, sha(data))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    audit(args.out.resolve(), args.write)
