"""Static RE-009 comparison for four rmp_serde serialize_field helpers for constant-key L1Map fields with wide rows, called
by the staking struct writer 0x56751e0 (abci window): validator_to_state 0x5675e90 (298 B, 48-byte rows),
user_states 0x56733f0 (298 B, 48-byte rows), retired_signers 0x56739b0 (286 B, 56-byte rows) and proposals 0x5676c30
(298 B, 160-byte rows). Each body writes its constant key, builds the 9-word L1Map pair iterator over its row stride and
calls its own rmp collect_seq. The probe is the validator_to_staged_rewards packet workspace plus, per key, a newtype key
over Address and two six-field structs whose last field is L1Map<Key, [u64; N]> with the native stride. The row types
are inferences that only fix the stride; the collect_seq bodies are not compared. Each probe helper is selected by
relocation qualification against its native body (the key length and stride differ between units). The four
third Exchange-writer copies (0x3d35ef0, 0x3d2eab0, 0x3d32c00, 0x3d30a90) reuse their canonical probe body; each needs
an abci caller chain and a row_binding of its collect_seq copy. Nothing executes the node binary.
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
UNITS = (("rmp_l1map_validator_to_state_serialize_field_5675e90", 0x5675E90, TOKEN, "validator_to_state", 48),
         ("rmp_l1map_user_states_serialize_field_56733f0", 0x56733F0, TOKEN, "user_states", 48),
         ("rmp_l1map_retired_signers_serialize_field_56739b0", 0x56739B0, TOKEN, "retired_signers", 56),
         ("rmp_l1map_proposals_serialize_field_5676c30", 0x5676C30, TOKEN, "proposals", 160),
         ("rmp_l1map_validator_to_state_serialize_field_3d35ef0", 0x3D35EF0, TOKEN, "validator_to_state", 48),
         ("rmp_l1map_user_states_serialize_field_3d2eab0", 0x3D2EAB0, TOKEN, "user_states", 48),
         ("rmp_l1map_retired_signers_serialize_field_3d32c00", 0x3D32C00, TOKEN, "retired_signers", 56),
         ("rmp_l1map_proposals_serialize_field_3d30a90", 0x3D30A90, TOKEN, "proposals", 160))
CANON = dict([("validator_to_state", 0x5675E90), ("user_states", 0x56733F0), ("retired_signers", 0x56739B0), ("proposals", 0x5676C30)])


def _shape(target, addr, cache=dict()):
    import re
    if addr not in cache:
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        out = []
        for i in md.disasm(target.body(addr), addr):
            op = i.op_str
            if (i.mnemonic.startswith("j") or i.mnemonic == "call") and op.startswith("0x"):
                op = "T"
            out.append(i.mnemonic + " " + re.sub(r"rip [+-] 0x[0-9a-f]+", "rip+D", op))
        cache[addr] = out
    return cache[addr]


def _callees(target, addr):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    body = target.body(addr)
    return sorted(set(int(i.op_str, 16) for i in md.disasm(body, addr) if i.mnemonic in ("call", "jmp")
                      and i.op_str.startswith("0x") and not addr <= int(i.op_str, 16) < addr + len(body)
                      and int(i.op_str, 16) in target.fdes))


def _fields_for(found, target, start):
    native = target.body(start)
    (f,) = [f for f in found if len(f[1]) == len(native) and compare(f[1], native, [r for r, _ in f[2]])["relocation_qualified"]]
    return f[2]


def row_binding(target, copy_seq, key, canon_seqs):
    """Copy collect_seq callees whose only shape-equal partner is a callee of the own canonical collect_seq and of no
    other canonical collect_seq of this packet (row-specific, discriminating)."""
    own = _callees(target, canon_seqs[key])
    others = set(x for k, s in canon_seqs.items() if k != key for x in _callees(target, s))
    rows = []
    for a in _callees(target, copy_seq):
        hit = [b for b in own if _shape(target, a) == _shape(target, b)]
        other_hit = [b for b in others if _shape(target, a) == _shape(target, b)]
        if len(hit) == 1 and hit[0] not in others and not other_hit:
            rows.append((hex(a), hex(hit[0]), len(target.body(a))))
    return rows
COPIES = None
CALLEES = dict([("3str9write_str17h", "rmp str writer"), ("11collect_seq17h", "rmp collect_seq over the L1Map pair iterator")])
KEYS = tuple(sorted(set(u[3].encode() for u in UNITS)))
CONTROLS = dict([
    ("Serialize passes the bare two-variant iterator to collect_seq, without the IterWrap newtype",
     ([("s.collect_seq(IterWrap(self.iter()))", "s.collect_seq(self.iter())")], [u[1] for u in UNITS])),
    ("validator_to_state rows L1Map<VsKey, [u64; 2]> (40-byte rows)",
     ([("validator_to_state: L1Map<VsKey, [u64; 3]>", "validator_to_state: L1Map<VsKey, [u64; 2]>")], [0x5675E90])),
    ("proposals rows L1Map<PrKey, [u64; 16]> (152-byte rows)",
     ([("proposals: L1Map<PrKey, [u64; 17]>", "proposals: L1Map<PrKey, [u64; 16]>")], [0x5676C30])),
])


def build(out, probe=PROBE):
    target = out / "target"
    env = dict(os.environ, RUSTFLAGS="-Csave-temps")
    subprocess.run(["cargo", "+1.95.0", "fetch", "--locked", "--manifest-path", str(probe / "Cargo.toml")],
                   cwd=ROOT, env=env, check=True)
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--locked", "--offline", "-j8", "--manifest-path",
                    str(probe / "Cargo.toml"), "--target-dir", str(target)], cwd=ROOT, env=env, check=True)
    return sorted((target / "release/deps").glob("app-*.rcgu.o"))


def bind(target, start, native, fields, expect):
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
    require([r["rodata"] for r in rows if "rodata" in r] == [expect], "key")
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


def controls(out, target):
    rows = []
    for n, (label, (pairs, aimed)) in enumerate(CONTROLS.items()):
        probe = out / ("control%d" % n)
        shutil.copytree(PROBE, probe, ignore=shutil.ignore_patterns("target"), dirs_exist_ok=True)
        text = (PROBE / "app/src/main.rs").read_text()
        for o, r in pairs:
            require(o in text, label)
            text = text.replace(o, r)
        (probe / "app/src/main.rs").write_text(text)
        found = rmp_only(functions(build(probe, probe), TOKEN))
        quals = dict()
        for start in aimed:
            native = target.body(start)
            quals[hex(start)] = any(len(b) == len(native) and compare(b, native, [r for r, _ in f])["relocation_qualified"]
                                    for _, b, f in found)
        sizes = sorted(set(len(b) for _, b, _ in found))
        print("control", label, "helper sizes", sizes, "relocation_qualified", quals)
        require(sizes and not any(quals.values()), label)
        rows.append(dict(control=label, body_bytes=sizes, relocation_qualified=quals))
    return rows


def audit(out, write):
    target = Target()
    print("node #115", sha(target.data))
    paths = build(out / "main")
    records, blob, cens = [], b"", {}
    found = rmp_only(functions(paths, TOKEN))
    for role, start, token, key, stride in UNITS:
        native = target.body(start)
        (name, body, fields), = [f for f in found if len(f[1]) == len(native)
                                 and compare(f[1], native, [r for r, _ in f[2]])["relocation_qualified"]]
        relocs = [r for r, _ in fields]
        require(len(native) == len(body), "size %x" % start)
        comparison = compare(body, native, relocs)
        require(comparison["relocation_qualified"], "not qualified %x" % start)
        mutations(target, start, body, native, relocs)
        print(hex(start), role, name, len(body), {k: v for k, v in comparison.items() if not isinstance(v, list)})
        links = bind(target, start, native, fields, key)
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
        extra = dict()
        if start != CANON[key]:
            canon_seqs = dict((k, [int(x["destination"], 16) for x in bind(target, s, target.body(s), _fields_for(found, target, s), k)
                                   if x.get("callee", "").startswith("rmp collect_seq")][0]) for k, s in CANON.items())
            rb = row_binding(target, seq[0], key, canon_seqs)
            print("  copy of", hex(CANON[key]), "row-specific callees bound to", hex(canon_seqs[key]), rb)
            require(rb, "row binding %x" % start)
            extra = dict(copy_of=hex(CANON[key]), canonical_collect_seq=hex(canon_seqs[key]), row_binding=rb)
        records.append(dict(role=role, symbol=name, start=start, end=start + len(native),
                            target_body_sha256=sha(native), source_offset=len(blob), source_length=len(body),
                            source_body_sha256=sha(body), relocations=relocs, comparison=comparison, links=links,
                            call_sites=sites, caller_windows=inside, caller_chain=owners,
                            collect_seq=hex(seq[0]), collect_seq_bytes=len(target.body(seq[0])), row_literals=rowlits,
                            key=key, row_stride=stride, **extra))
        blob += body
    result = dict(target_sha256=sha(target.data), records=records, census=cens,
                  controls=controls(out, target))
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
