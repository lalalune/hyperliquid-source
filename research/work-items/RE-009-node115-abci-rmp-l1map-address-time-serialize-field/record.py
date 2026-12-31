"""Static RE-009 comparison for the rmp_serde serialize_field helper for an L1Map<Address, Time> value at 0x5678d30, 271 B.

Same body shape as the L1Map<Address, u64> helper at 0x5678ea0, with a different collect_seq callee (0x52861a0). Its two
call sites in the struct writer 0x56751e0 (called from both abci Exchange writer copies) pass the keys jail_until and
signer_to_last_manual_unjail_time. The 32-byte rows hold a 20-byte Address and a 12-byte value. The value type is bound
through the native callee tree: from 0x52861a0 it reaches the Address writer 0x5320910 and the Display (collect_str)
value serializer 0x5307510, but not the rmp u64 writer 0x5320130, which the u64-row collect_seq 0x52d3e50 reaches.
The probe is the u64-row packet workspace with the u64 structs replaced by a Time newtype over a 12-byte Stamp
(serialize_newtype_struct Time, collect_str of the Stamp), a struct with both keys, and four six-field structs whose
last field is L1Map<Address, Time>. Nothing executes the node binary.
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
abci_chain = _ptc.abci_chain

PROBE = HERE / "probe"
TOKEN = "SerializeStruct$GT$15serialize_field17h"
UNITS = tuple(("rmp_l1map_address_time_serialize_field_%x" % a, a, TOKEN) for a in (0x3D32190, 0x5678D30))
COPIES = None
CALLEES = dict([("3str9write_str17h", "rmp str writer"), ("11collect_seq17h", "rmp collect_seq over the L1Map pair iterator")])
KEYS = ()
CONTROLS = dict([
    ("Serialize passes the bare two-variant iterator to collect_seq, without the IterWrap newtype",
     [("s.collect_seq(IterWrap(self.iter()))", "s.collect_seq(self.iter())")]),
    ("Stamp fraction widened to u64 (40-byte rows)",
     [("frac: u32 }", "frac: u64 }")]),
    ("no inline hint on L1Map::iter",
     [("    #[inline]\n    pub fn iter(&self)", "    pub fn iter(&self)")]),
])


STRUCT_WRITER = 0x56751E0
COLLECT_SEQ = 0x52861A0
U64_ROW_COLLECT_SEQ = 0x52D3E50
ADDRESS_WRITER = 0x5320910
DISPLAY_VALUE = 0x5307510
U64_WRITER = 0x5320130
COPY = 0x3D32190
COPY_STRUCT_WRITER = 0x3D30D90
COPY_COLLECT_SEQ = 0x4155DF0
TIME_ROW_CALLEES = (0x5137C50, 0x531F7E0)
U64_ROW_CALLEES = (0x5133940, 0x531FFF0)


def shape(target, addr):
    """Instruction stream with branch/call targets and rip displacements masked."""
    import re
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    out = []
    for i in md.disasm(target.body(addr), addr):
        op = i.op_str
        if (i.mnemonic.startswith("j") or i.mnemonic == "call") and op.startswith("0x"):
            op = "T"
        out.append(i.mnemonic + " " + re.sub(r"rip [+-] 0x[0-9a-f]+", "rip+D", op))
    return out


def copy_rows(target):
    """Bind the copy collect_seq row type: its direct callees that are shape-equal to the Time-row and u64-row callees."""
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    body = target.body(COPY_COLLECT_SEQ)
    dests = sorted(set(int(i.op_str, 16) for i in md.disasm(body, COPY_COLLECT_SEQ)
                       if i.mnemonic in ("call", "jmp") and i.op_str.startswith("0x")
                       and not COPY_COLLECT_SEQ <= int(i.op_str, 16) < COPY_COLLECT_SEQ + len(body)
                       and int(i.op_str, 16) in target.fdes))
    hit = lambda refs: [[hex(d) for d in dests if shape(target, d) == shape(target, r)] for r in refs]
    return dict(time_row=hit(TIME_ROW_CALLEES), u64_row=hit(U64_ROW_CALLEES))


def callee_tree(target, root, depth=4):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    seen, frontier = set([root]), [root]
    for _ in range(depth):
        nxt = []
        for a in frontier:
            if a not in target.fdes:
                continue
            body = target.body(a)
            for ins in md.disasm(body, a):
                if ins.mnemonic in ("call", "jmp") and ins.op_str.startswith("0x"):
                    x = int(ins.op_str, 16)
                    if not a <= x < a + len(body) and x not in seen:
                        seen.add(x)
                        nxt.append(x)
        frontier = nxt
    return seen


def fde_start(target, addr):
    _, ents = elf_index.unwind_index(target.data)
    hits = [e["start"] for e in ents if e["start"] <= addr < e["start"] + len(target.body(e["start"]))]
    require(len(hits) == 1, "fde %x" % addr)
    return hits[0]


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
    require(not [r for r in rows if "rodata" in r], "no rodata")
    require(sorted(set(r["callee"] for r in rows)) == sorted(CALLEES.values()), "callees")
    return rows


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
        found = rmp_only(functions(build(probe, probe), UNITS[0][2]))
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
        (name, body, fields), = rmp_only(functions(paths, token))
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
        comp = dict((w["id"], w.get("component")) for w in windows)
        require(not [i for k in inside for i in k], "helper call sites already registered")
        seq = [int(l["destination"], 16) for l in links if "collect_seq" in l["source_symbol"]]
        if start == COPY:
            owners = sorted(set(fde_start(target, int(x, 16)) for x in sites))
            require(owners == [COPY_STRUCT_WRITER], "call sites outside %x" % COPY_STRUCT_WRITER)
            chain = abci_chain(target, start, windows, depth=4)
            print("  caller chain", [(p["path"], p["site"], [i for i, _ in p["windows"]]) for p in chain])
            require(seq == [COPY_COLLECT_SEQ], "copy collect_seq destination")
            rows = copy_rows(target)
            print("  copy collect_seq", hex(COPY_COLLECT_SEQ), len(target.body(COPY_COLLECT_SEQ)), "B, shape-equal callees", rows)
            require(all(len(x) == 1 for x in rows["time_row"]) and not any(rows["u64_row"]), "copy row type")
            extra = dict(caller_chain=chain, collect_seq_row_binding=rows)
        else:
            owners = sorted(set(fde_start(target, int(x, 16)) for x in sites))
            require(owners == [STRUCT_WRITER], "call sites outside %x" % STRUCT_WRITER)
            up = [hex(s) for s in call_sites(target, STRUCT_WRITER)]
            up_in = [[w["id"] for w in windows if w["start"] <= int(x, 16) < w["end"]] for x in up]
            print("  struct writer", hex(STRUCT_WRITER), "call sites", list(zip(up, up_in)))
            require(up and all(k and all(comp[i] == "abci" for i in k) for k in up_in), "no abci caller chain")
            require(seq == [COLLECT_SEQ], "collect_seq destination")
            tree = callee_tree(target, COLLECT_SEQ)
            marks = dict((hex(a), a in tree) for a in (ADDRESS_WRITER, DISPLAY_VALUE, U64_WRITER))
            print("  collect_seq tree", len(tree), marks)
            require(marks == dict([(hex(ADDRESS_WRITER), True), (hex(DISPLAY_VALUE), True), (hex(U64_WRITER), False)]), "tree")
            other = callee_tree(target, U64_ROW_COLLECT_SEQ)
            other_marks = dict((hex(a), a in other) for a in (ADDRESS_WRITER, DISPLAY_VALUE, U64_WRITER))
            print("  u64-row collect_seq tree", hex(U64_ROW_COLLECT_SEQ), len(other), other_marks)
            require(other_marks == dict([(hex(ADDRESS_WRITER), True), (hex(DISPLAY_VALUE), False), (hex(U64_WRITER), True)]), "u64 tree")
            extra = dict()
        records.append(dict(role=role, symbol=name, start=start, end=start + len(native),
                            target_body_sha256=sha(native), source_offset=len(blob), source_length=len(body),
                            source_body_sha256=sha(body), relocations=relocs, comparison=comparison, links=links,
                            call_sites=sites, caller_windows=inside, **extra))
        blob += body
    result = dict(target_sha256=sha(target.data), records=records, census=cens,
                  controls=controls(out, target.body(0x5678D30)))
    for fname, data in (("bodies.bin", blob), ("compiled.json", (json.dumps(result, indent=2, sort_keys=True) + "\n").encode())):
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
