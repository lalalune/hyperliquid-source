"""RE-005: unwind records of registered serialization windows in node #115.

Target: artifacts/node/115/hl-node
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301

  verify.py --check     compare the committed compiled records with the target .eh_frame and .eh_frame_hdr
  verify.py --rebuild   also recompile the three source harnesses and require identical records
  verify.py --write     --rebuild, then write records.json

Each window is bound to one compiled function by comparing its body with the target outside
relocation fields. For that function the object .eh_frame gives the CIE record, the FDE address
range and the FDE call frame program with its padding. The target is parsed, never executed.
"""
import argparse
import hashlib
import json
import runpy
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import sections  # noqa: E402

TARGET = "artifacts/node/115/hl-node"
SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
WI = HERE.parent
CROSS_PY = WI / "RE-005-node115-bincode-fork-cross-cgu-reloc-placements/rebuild.py"
CGU_DIR = WI / "RE-005-node115-bincode-fork-cgu-reloc-placements"
GATE_DIR = WI / "RE-005-node115-bincode-fork-gate-closure"
CENSUS_PY = WI / "RE-001-node115-first-party-byte-census/census.py"
SIGNING_PY = WI / "RE-008-node115-consensus-signing-bindings/verify.py"
LIMBS_PY = WI / "RE-008-node115-consensus-signature-limbs/replay_limbs.py"
EXPECTING = [(0x22f5c20, "28exp_014_enum_transactionwire"), (0x44dc0f0, "28exp_014_enum_transactionwire"),
             (0x5b09810, "28exp_014_enum_transactionwire"), (0x22f5be0, "36exp_130_struct_transactionsignedwire"),
             (0x44dc510, "36exp_130_struct_transactionsignedwire"), (0x5b09670, "36exp_130_struct_transactionsignedwire"),
             (0x29b0550, "37exp_075_struct_logflattendeserializer"), (0x50d9500, "37exp_075_struct_logflattendeserializer"),
             (0x29b05d0, "39exp_076_struct_logunflattendeserializer"),
             (0x50d93a0, "39exp_076_struct_logunflattendeserializer")]
WORD = (0x5821f30, "6word32", 422)
PC32 = 2
DEC = "2de15decode_u8_array"
U8 = "2dehNtB6_6Decode6decode"
WAVE6 = [(0x2cd7960, "a", U8), (0x2cd7ca0, "a", DEC + "Kj20_"), (0x5821430, "a", DEC + "Kj20_"),
         (0x2cd7d20, "a", DEC + "Kj14_")]
COLD = 0x5822700
COLD_CANDIDATES = ("fp_cold_invalid_int_u32", "fp_cold_invalid_int_u64", "fp_cold_invalid_int_usize")


def check(ok, what):
    if not ok:
        raise ValueError(what)


def sha(data):
    return hashlib.sha256(data).hexdigest()


class Target:
    def __init__(self, data):
        check(sha(data) == SHA256, "target digest")
        self.data = data
        self.secs = {s["name"]: s for s in sections(data)}
        f = self.secs[".eh_frame"]
        base, lim, va = f["offset"], f["offset"] + f["size"], f["address"]
        self.cies, self.fdes, pos = {}, {}, base
        while pos < lim:
            length = struct.unpack_from("<I", data, pos)[0]
            if length == 0:
                break
            check(length != 0xffffffff, "32-bit records")
            body, end = pos + 8, pos + 4 + length
            cid = struct.unpack_from("<I", data, pos + 4)[0]
            here = va + pos - base
            if cid == 0:
                self.cies[here] = data[pos:end]
            else:
                begin = va + body - base + struct.unpack_from("<i", data, body)[0]
                check(begin not in self.fdes, "one FDE per start")
                self.fdes[begin] = dict(fde=here, cie=here + 4 - cid, range=struct.unpack_from("<i", data, body + 4)[0],
                                        program=data[body + 8:end])
            pos = end
        h = self.secs[".eh_frame_hdr"]
        hb, hva = h["offset"], h["address"]
        check(tuple(data[hb:hb + 4]) == (1, 0x1b, 0x03, 0x3b), "eh_frame_hdr encodings")
        count = struct.unpack_from("<I", data, hb + 8)[0]
        self.table = {}
        for i in range(count):
            loc, fde = struct.unpack_from("<ii", data, hb + 12 + 8 * i)
            self.table[hva + loc] = hva + fde

    def body(self, start, size):
        t = self.secs[".text"]
        off = t["offset"] + start - t["address"]
        return self.data[off:off + size]


def obj_frames(obj):
    """Map text section index to offset, range, program and CIE record from a relocatable .eh_frame."""
    idx = [i for i in range(len(obj.sh)) if obj.section_name(i) == ".eh_frame"]
    check(len(idx) == 1, "one .eh_frame")
    data, rels = obj.section(idx[0]), {r[0]: r for r in obj.rel[idx[0]]}
    cies, out, pos = {}, {}, 0
    while pos < len(data):
        length = struct.unpack_from("<I", data, pos)[0]
        if length == 0:
            break
        end, cid = pos + 4 + length, struct.unpack_from("<I", data, pos + 4)[0]
        if cid == 0:
            cies[pos] = data[pos:end]
        else:
            off, kind, add, sym = rels[pos + 8]
            check(kind == PC32 and struct.unpack_from("<i", data, pos + 8)[0] == 0, "pc_begin field")
            name, stype, shndx, value, _ = obj.syms[sym]
            check(shndx not in out, "one FDE per section")
            out[shndx] = dict(offset=add + (0 if stype == 3 else value), range=struct.unpack_from("<i", data, pos + 12)[0],
                              program=data[pos + 16:end], cie=cies[pos + 4 - cid])
        pos = end
    return out


def bind(obj, idx, name, start, target, group):
    body = obj.section(idx)
    masked = set()
    for off, _, _, _ in obj.rel[idx]:
        masked.update(range(off, off + 4))
    tbody = target.body(start, len(body))
    differ = [i for i in range(len(body)) if i not in masked and body[i] != tbody[i]]
    check(not differ, f"{start:#x}: body differs outside relocations at {differ[:4]}")
    frame = obj_frames(obj)[idx]
    check(frame["offset"] == 0, "FDE starts at function")
    return dict(start=f"{start:#x}", size=len(body), group=group, symbol=name,
                relocation_bytes=len(masked), fde_range=frame["range"],
                program=frame["program"].hex(), cie=frame["cie"].hex())


def find(obj, token, size):
    hits = [(name, idx) for name, kind, idx, value, sz in obj.syms
            if kind == 2 and idx and token in name and value == 0 and sz == size == len(obj.section(idx))]
    check(len(hits) == 1, "%d compiled functions for %s" % (len(hits), token))
    return hits[0]


def compile_other_packets(target, dest, Object):
    "Bodies compiled by the byte census, signing-bindings and signature-limbs packets."
    rows = []
    census = runpy.run_path(str(CENSUS_PY))
    obj = Object(census["compile_crate_obj"](ROOT)[0])
    for start, token in EXPECTING:
        name, idx = find(obj, "15expecting_wave3" + token, 25)
        rows.append(bind(obj, idx, name, start, target, "byte-census"))
    signing = runpy.run_path(str(SIGNING_PY))
    (dest / "signing").mkdir()
    regular, _ = signing["build"](dest / "signing")
    obj = Object(regular)
    name, idx = find(obj, WORD[1], WORD[2])
    rows.append(bind(obj, idx, name, WORD[0], target, "signing-bindings"))
    limbs = runpy.run_path(str(LIMBS_PY))
    archive = next((Path.home() / ".cargo/registry/cache").glob("*/bincode-2.0.1.crate"))
    (dest / "limbs").mkdir()
    limbs["prepare"](dest / "limbs", archive)
    for case in limbs["CASES"]:
        start, upstream = case[0], case[-1]
        limbs["compile_body"](dest / "limbs", upstream)
        obj = Object((dest / "limbs/limbs.o").read_bytes())
        name, idx = find(obj, "5limbs", target.fdes[start]["range"])
        rows.append(bind(obj, idx, name, start, target, "signature-limbs"))
    return rows


def compile_records(target, dest):
    cross = runpy.run_path(str(CROSS_PY))
    cgu = runpy.run_path(str(CGU_DIR / "rebuild.py"))
    rows = []
    units, _ = cross["build"](dest)
    for start, unit, fragment in cross["WINDOWS"]:
        name, idx = units[unit].function(fragment)
        rows.append(bind(units[unit], idx, name, start, target, "cross-cgu"))
    for start, unit, fragment in WAVE6:
        name, idx = units[unit].function(fragment)
        rows.append(bind(units[unit], idx, name, start, target, "cross-cgu"))
    (dest / "cgu").mkdir()
    lib, _ = cgu["build"](dest / "cgu")
    sym = dict(cgu["functions"](lib))
    for w in json.loads((CGU_DIR / "linked-comparison.json").read_text(encoding="utf-8"))["windows"]:
        rows.append(bind(lib, sym[w["symbol"]], w["symbol"], int(w["start"], 16), target, "bincode-fork-cgu"))
    gate = dest / "gate.o"
    subprocess.run(["rustc", "+1.95.0", "--edition=2021", "--crate-type=rlib",
                    "--crate-name=node115_bincode_fork_gate_closure", "-Copt-level=3", "-Coverflow-checks=yes",
                    "--emit=obj", str(GATE_DIR / "lib.rs"), "-o", str(gate)], check=True, capture_output=True)
    obj = cross["Object"](gate.read_bytes())
    hits = []
    for name, kind, idx, value, size in obj.syms:
        if kind == 2 and idx and any(c in name for c in COLD_CANDIDATES):
            try:
                hits.append(bind(obj, idx, name, COLD, target, "gate-closure"))
            except ValueError:
                pass
    check(hits, "cold_invalid_int bound")
    rows.append(hits[0])
    rows += compile_other_packets(target, dest, cross["Object"])
    rows.sort(key=lambda r: int(r["start"], 16))
    return rows, len(hits)


def check_records(target, rows):
    out = []
    for r in rows:
        start = int(r["start"], 16)
        fde = target.fdes.get(start)
        check(fde is not None, r["start"] + ": target FDE")
        out.append(dict(start=r["start"], size=r["size"],
                        range_equal=fde["range"] == r["size"] == r["fde_range"],
                        program_equal=fde["program"].hex() == r["program"],
                        cie_equal=target.cies[fde["cie"]].hex() == r["cie"],
                        hdr_entry=target.table.get(start) == fde["fde"],
                        program_bytes=len(fde["program"])))
    return out


def controls(target, rows):
    """Wrong inputs that must be rejected: other programs, a flipped bit, a longer range.

    twins counts windows whose next target FDE has the same range and program, so the
    unwind record alone cannot tell them apart; the body binding does."""
    rejected = total = twins = 0
    programs = sorted({r["program"] for r in rows})
    starts = sorted(target.fdes)
    for r in rows:
        start = int(r["start"], 16)
        fde = target.fdes[start]
        for other in programs:
            if other != r["program"]:
                total += 1
                rejected += fde["program"].hex() != other
        flipped = bytearray(bytes.fromhex(r["program"]))
        flipped[0] ^= 1
        nxt = target.fdes[starts[starts.index(start) + 1]]
        total += 2
        rejected += fde["program"] != bytes(flipped)
        rejected += fde["range"] != r["size"] + 1
        twins += (nxt["program"].hex(), nxt["range"]) == (r["program"], r["size"])
    return dict(controls=total, rejected=rejected, distinct_programs=len(programs), twins=twins)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--rebuild", action="store_true")
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--registry", action="store_true", help="report which byte-window shard registers each extent")
    args = ap.parse_args()
    target = Target((ROOT / TARGET).read_bytes())
    path = HERE / "records.json"
    if args.rebuild or args.write:
        with tempfile.TemporaryDirectory() as td:
            rows, cold = compile_records(target, Path(td))
        print(f"rebuild: {len(rows)} windows bound to compiled functions; cold_invalid_int candidates equal: {cold}")
        if args.write:
            path.write_text(json.dumps(dict(target=dict(path=TARGET, sha256=SHA256),
                                            rustc="1.95.0 (59807616e 2026-04-14)", windows=rows), indent=1) + "\n", encoding="utf-8")
        check(json.loads(path.read_text(encoding="utf-8"))["windows"] == rows, "rebuild reproduces committed records")
        print("rebuild: records identical to records.json")
    rows = json.loads(path.read_text(encoding="utf-8"))["windows"]
    if args.registry:
        where = {}

        def walk(node, name):
            if isinstance(node, dict):
                if isinstance(node.get("start"), int) and isinstance(node.get("end"), int) and "id" in node:
                    where.setdefault((node["start"], node["end"]), []).append((name, node.get("component")))
                else:
                    for v in node.values():
                        walk(v, name)
            elif isinstance(node, list):
                for v in node:
                    walk(v, name)
        for shard in [ROOT / "research/byte-windows.json"] + sorted((ROOT / "research/byte-windows").glob("*.json")):
            walk(json.loads(shard.read_text(encoding="utf-8")), shard.name)
        for r in rows:
            start = int(r["start"], 16)
            print("registry", r["start"], r["size"], where.get((start, start + r["size"]), "unregistered"))
    res = check_records(target, rows)
    for r in res:
        print(r["start"], r["size"], "range", r["range_equal"], "program", r["program_equal"],
              "cie", r["cie_equal"], "hdr", r["hdr_entry"], "program_bytes", r["program_bytes"])
    ok = [r for r in res if r["range_equal"] and r["program_equal"] and r["cie_equal"] and r["hdr_entry"]]
    ctl = controls(target, rows)
    print("summary: %d/%d windows equal in FDE range, CFA program with padding, CIE record and hdr entry; "
          "%d code bytes; %d FDE program bytes" % (len(ok), len(res), sum(r["size"] for r in ok),
                                                   sum(r["program_bytes"] for r in ok)))
    print("controls: %d/%d rejected; %d distinct programs; %d windows have a next FDE with the same range and program"
          % (ctl["rejected"], ctl["controls"], ctl["distinct_programs"], ctl["twins"]))
    check(len(ok) == len(res) and ctl["rejected"] == ctl["controls"], "all records equal and all controls rejected")


if __name__ == "__main__":
    main()
