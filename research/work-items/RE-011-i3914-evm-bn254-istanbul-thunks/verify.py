#!/usr/bin/env python3
"""RE-011 (#3914 lead review): HyperEVM bn254 Istanbul PrecompileEthFn closures on node #115.

Builds lib.rs (revm-precompile =36.0.3, offline, locked, rustc 1.95.0, one codegen
unit), takes the three FnOnce::call_once shims, and compares each with the complete
target FDE. The one GOTPCREL field per body stays masked (it is not filled from the target).
Separately it checks that each target GOT slot is an R_X86_64_RELATIVE word whose
addend is the start of the registered revm-precompile window of the same run function,
and that the evm selector table (0x6492f30 + 0x28 * i) stores these closures for 0x06..0x08.

  verify.py             rebuild and require the committed records.json / bodies.bin
  verify.py --write     rebuild and rewrite records.json / bodies.bin
  verify.py --register  write this packet shard and evidence pins
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PACKET_REL = HERE.relative_to(ROOT).as_posix()
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import eh_frame_records  # noqa: E402

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SHARD_REL = "research/byte-windows/evm-bn254-istanbul-thunks.json"
TABLE = 0x6492F30
STRIDE = 0x28
TARGETS = [
    (0x46E8790, 14, 0x06, "run_add", "ISTANBUL_ADD_GAS_COST", "node115-thinlto-5c15e20"),
    (0x46E7FE0, 14, 0x07, "run_mul", "ISTANBUL_MUL_GAS_COST", "node115-thinlto-5c16080"),
    (0x46E87A0, 20, 0x08, "run_pair", "ISTANBUL_PAIR_PER_POINT, ISTANBUL_PAIR_BASE", "node115-thinlto-5c162b0"),
]
GOTPCREL = (9, 41, 42)


def _strict_object_pairs_223_0204(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def require(cond, msg):
    if not cond:
        raise SystemExit("FAIL: " + msg)


def obj_functions(obj: bytes):
    shoff = struct.unpack_from("<Q", obj, 40)[0]
    ent, cnt, _shstr = struct.unpack_from("<HHH", obj, 58)
    sh = [struct.unpack_from("<IIQQQQIIQQ", obj, shoff + i * ent) for i in range(cnt)]
    symtab = next(s for s in sh if s[1] == 2)
    strtab = sh[symtab[6]]
    strs = obj[strtab[4]:strtab[4] + strtab[5]]
    syms = []
    for pos in range(symtab[4], symtab[4] + symtab[5], 24):
        n, info, _o, shndx, val, size = struct.unpack_from("<IBBHQQ", obj, pos)
        syms.append((strs[n:strs.index(b"\0", n)].decode(), info, shndx, val, size))
    rels = {}
    for s in sh:
        if s[1] == 4:
            for pos in range(s[4], s[4] + s[5], 24):
                off, info, add = struct.unpack_from("<QQq", obj, pos)
                rels.setdefault(s[7], []).append((off, info & 0xFFFFFFFF, add, syms[info >> 32][0]))
    out = {}
    for name, info, shndx, val, size in syms:
        if info & 0xF == 2 and size and 0 < shndx < cnt:
            sec = sh[shndx]
            body = obj[sec[4] + val:sec[4] + val + size]
            mine = [(o - val, t, a, n) for o, t, a, n in rels.get(shndx, []) if val <= o < val + size]
            out[name] = (body, sorted(mine))
    return out


def build() -> dict:
    with tempfile.TemporaryDirectory(prefix="re011_bn254_thunks_") as td:
        d = Path(td)
        for fn in ("Cargo.toml", "Cargo.lock", "lib.rs"):
            shutil.copy2(HERE / fn, d / fn)
        env = dict(os.environ, CARGO_TARGET_DIR=str(d / "target"))
        cmd = ["cargo", "+1.95.0", "rustc", "--offline", "--locked", "--release", "--lib", "--",
               "--emit=obj", "-C", "codegen-units=1"]
        subprocess.run(cmd, cwd=d, env=env, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        objs = sorted((d / "target/release/deps").glob("node115_evm_bn254_istanbul_thunks-*.o"))
        require(len(objs) == 1, f"expected one object, got {objs}")
        funcs = obj_functions(objs[0].read_bytes())
    by_callee = {}
    for name, (body, rels) in funcs.items():
        if "FnOnce9call_once" not in name:
            continue
        require(len(rels) == 1 and rels[0][1] in GOTPCREL, f"{name}: expected one GOTPCREL, got {rels}")
        sym = rels[0][3]
        callee = next((r for r in ("run_add", "run_mul", "run_pair") if f"{len(r)}{r}17h" in sym), None)
        require(callee and "15revm_precompile5bn254" in sym, f"{name}: unexpected callee {sym}")
        require(callee not in by_callee, f"duplicate shim for {callee}")
        by_callee[callee] = (name, body, rels)
    require(sorted(by_callee) == ["run_add", "run_mul", "run_pair"], f"shims found: {sorted(by_callee)}")
    return by_callee


class Target:
    def __init__(self):
        self.data = (ROOT / TARGET_REL).read_bytes()
        require(sha(self.data) == TARGET_SHA256, "node #115 target identity mismatch")
        self.secs = sections(self.data)
        self.fdes = {f["start"]: f["end"] for f in eh_frame_records(self.data, self.secs)[1]}
        self.relative = {}
        for s in self.secs:
            if s["name"] == ".rela.dyn":
                for pos in range(s["offset"], s["offset"] + s["size"], 24):
                    off, info, add = struct.unpack_from("<QQq", self.data, pos)
                    if info & 0xFFFFFFFF == 8:
                        self.relative[off] = add

    def read(self, va, n):
        for s in self.secs:
            if s["address"] and s["type"] != 8 and s["address"] <= va < s["address"] + s["size"]:
                o = s["offset"] + va - s["address"]
                return self.data[o:o + n]
        raise SystemExit(f"FAIL: {va:#x} not file-backed")


def registry_windows():
    idx = json.loads((ROOT / "research/byte-windows.json").read_text(encoding="utf-8"))
    out = {w["id"]: w for w in idx.get("windows", [])}
    for rel in idx["shards"]:
        for w in json.loads((ROOT / rel).read_text(encoding="utf-8"))["windows"]:
            out[w["id"]] = w
    return out


def qualifies(src, tgt, masked):
    res = compare(src, tgt, masked)
    return res["relocation_qualified"] and not res["non_relocation_difference_offsets"]


def run(log):
    tgt = Target()
    reg = registry_windows()
    shims = build()
    bodies = bytearray()
    records = []
    tested = rejected = 0
    for i, (va, size, addr_byte, callee, consts, run_id) in enumerate(TARGETS):
        require(tgt.fdes.get(va) == va + size, f"no complete FDE {va:#x}+{size}")
        target = tgt.read(va, size)
        name, body, rels = shims[callee]
        require(len(body) == size, f"{callee}: compiled {len(body)} B, target {size} B")
        off, rtype, add, sym = rels[0]
        masked = [{"offset": off, "width": 4, "type": rtype, "addend": add, "symbol": sym}]
        res = compare(body, target, masked)
        require(qualifies(body, target, masked), f"{callee}: bytes outside the GOTPCREL field differ")
        disp = struct.unpack_from("<i", target, off)[0]
        slot = va + off - add + disp
        require(slot in tgt.relative, f"{callee}: GOT slot {slot:#x} has no RELATIVE word")
        run_w = reg.get(run_id)
        require(run_w is not None and run_w["start"] == tgt.relative[slot], f"{callee}: slot {slot:#x} is not {run_id}")
        require(callee in run_w["label"], f"{run_id} label does not name {callee}")
        rec = TABLE + STRIDE * (i + 2)
        require(tgt.relative.get(rec + 0x18) == va, f"table record {rec:#x}+0x18 does not point at {va:#x}")
        flipped = bytes([body[0] ^ 1]) + body[1:]
        gas_bad = body[:4] + bytes([body[4] ^ 0x10]) + body[5:]
        for src, other in ((flipped, target), (body, tgt.read(va + 1, size)), (gas_bad, target)):
            tested += 1
            rejected += not qualifies(src, other, masked)
        got = tgt.relative[slot]
        res_eq = res["raw_equal_bytes"]
        log.append(f"{va:#x} {size} B {callee}({consts}) raw_equal_bytes={res_eq}/{size} "
                   f"masked GOTPCREL +{off}; GOT {slot:#x} -> {got:#x} = {run_id}; table record {rec:#x} addr 0x{addr_byte:02x}")
        records.append({
            "id": f"node115-evm-bn254-istanbul-{callee.replace(chr(95), chr(45))}-{va:x}",
            "label": f"evm HyperEVM precompile 0x{addr_byte:02x} closure |i, g| bn254::{callee}(i, {consts}, g) as PrecompileEthFn",
            "symbol": name, "start": va, "end": va + size,
            "target_body_sha256": sha(target), "source_offset": len(bodies), "source_length": size,
            "source_body_sha256": sha(body), "raw_equal_bytes": res["raw_equal_bytes"],
            "got_slot": slot, "got_slot_points_to": run_id, "table_record": rec, "relocations": masked,
        })
        bodies.extend(body)
    require(tested == rejected == 9, f"negative controls rejected {rejected} of {tested}")
    log.append(f"negative controls rejected {rejected} of {tested}")
    doc = {"schema_version": 1, "issue": 3914, "component": "evm", "target_sha256": TARGET_SHA256,
           "build": "cargo +1.95.0 rustc --offline --locked --release --lib -- --emit=obj -C codegen-units=1",
           "summary": {"windows": len(records), "bytes": len(bodies),
                       "raw_equal_bytes": sum(r["raw_equal_bytes"] for r in records),
                       "masked_relocation_bytes": 4 * len(records)},
           "negative_controls": {"tested": tested, "rejected": rejected}, "records": records}
    return bytes(bodies), (json.dumps(doc, indent=1) + "\n").encode()


def register():
    doc = json.loads((HERE / "records.json").read_text(encoding="utf-8"), object_pairs_hook=_strict_object_pairs_223_0204)
    rec_rel, bod_rel = f"{PACKET_REL}/records.json", f"{PACKET_REL}/bodies.bin"
    rows = []
    for i, r in enumerate(doc["records"]):
        rows.append({
            "id": r["id"], "target": "node115", "component": "evm", "label": r["label"],
            "source_kind": "first-party rustc 1.95.0 rebuild against revm-precompile 36.0.3",
            "start": r["start"], "end": r["end"], "target_body_sha256": r["target_body_sha256"],
            "evidence": rec_rel,
            "boundary_basis": "Complete .eh_frame FDE; compiled FnOnce::call_once shim of equal length; "
                              "GOT slot and evm selector-table record checked",
            "source": {"path": bod_rel, "encoding": "binary", "offset": r["source_offset"],
                       "length": r["source_length"], "body_sha256": r["source_body_sha256"]},
            "relocations": {"path": rec_rel, "pointer": ["records", i, "relocations"]},
        })
    for row in rows:
        for w in registry_windows().values():
            if w.get("target") == "node115" and w["id"] != row["id"] and w["start"] < row["end"] and row["start"] < w["end"]:
                raise SystemExit("FAIL: %s overlaps %s" % (row["id"], w["id"]))
    shard = json.dumps({"schema_version": 1, "windows": rows}, separators=(",", ":")) + "\n"
    (ROOT / SHARD_REL).write_text(shard, encoding="utf-8")
    idx_path = ROOT / "research/byte-windows.json"
    idx = json.loads(idx_path.read_text(encoding="utf-8"))
    if SHARD_REL not in idx["shards"]:
        idx["shards"].append(SHARD_REL)
    idx["evidence_sha256"][rec_rel] = sha((HERE / "records.json").read_bytes())
    idx["evidence_sha256"][bod_rel] = sha((HERE / "bodies.bin").read_bytes())
    idx_path.write_text(json.dumps(idx, separators=(",", ":")) + "\n", encoding="utf-8")
    print(f"registered {len(rows)} windows in {SHARD_REL}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--register", action="store_true")
    args = ap.parse_args()
    if args.register:
        register()
        return 0
    log = []
    bodies, rec = run(log)
    print("\n".join(log))
    if args.write:
        (HERE / "bodies.bin").write_bytes(bodies)
        (HERE / "records.json").write_bytes(rec)
        print("WROTE bodies.bin records.json")
    else:
        require((HERE / "bodies.bin").read_bytes() == bodies, "bodies.bin differs from rebuild")
        require((HERE / "records.json").read_bytes() == rec, "records.json differs from rebuild")
        print("CHECK PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
