#!/usr/bin/env python3
"""Verify the matched placed-order clone + book insert wrappers (0x5187640, 0x5187ac0) against node #115.

  verify.py                    check committed bodies.bin, records.json, LSDA, relocations, and all byte flips
  verify.py --objects DIR      also check post-ThinLTO objects in DIR against node #115 and committed files
  verify.py --objects DIR --write   rewrite bodies.bin and records.json from DIR
  verify.py --rebuild          run build.sh twice in fresh directories (determinism) and verify against committed files
  verify.py --self-test        also run structural negative/corruption controls

Static analysis only: artifacts/node/115/hl-node is read as data and never executed; nothing built is run.
"""
import argparse
import copy
import hashlib
import json
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

from byte_progress import compare  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import eh_frame_records  # noqa: E402

TARGET = "artifacts/node/115/hl-node"
TARGET_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
R_64, R_PLT32, R_GOTPCREL = 1, 4, 9
GOT_KINDS = (9, 41, 42)


def _strict_object_pairs_218_2334(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def sha(data):
    return hashlib.sha256(data).hexdigest()


class Target:
    def __init__(self):
        self.data = (ROOT / TARGET).read_bytes()
        if sha(self.data) != TARGET_SHA:
            raise RuntimeError("target digest mismatch")
        self.secs = [s for s in sections(self.data) if s["address"]]
        _, fdes = eh_frame_records(self.data)
        self.fde = {f["start"]: f["end"] for f in fdes}
        self.got_imports = self._load_got_imports()

    def _load_got_imports(self):
        sec_map = {s["name"]: s for s in sections(self.data)}
        rela = sec_map[".rela.dyn"]
        dynsym = sec_map[".dynsym"]
        dynstr = sec_map[".dynstr"]
        dstr = self.data[dynstr["offset"] : dynstr["offset"] + dynstr["size"]]
        out = {}
        for off in range(rela["offset"], rela["offset"] + rela["size"], 24):
            slot, info, addend = struct.unpack_from("<QQq", self.data, off)
            rtype = info & 0xFFFFFFFF
            if rtype == 8:
                out[slot] = ("RELATIVE", addend)
            else:
                sym_idx = info >> 32
                st_name = struct.unpack_from("<I", self.data, dynsym["offset"] + sym_idx * 24)[0]
                end = dstr.index(0, st_name)
                out[slot] = ("SYMBOL", dstr[st_name:end].decode("ascii"))
        return out

    def at(self, va, size):
        for s in self.secs:
            if s["address"] <= va < s["address"] + s["size"]:
                o = s["offset"] + va - s["address"]
                return s["name"], self.data[o : o + size]
        return None, b""

    def body(self, va):
        return self.at(va, self.fde[va] - va)[1]

    def operand(self, at):
        return at + 4 + struct.unpack("<i", self.at(at, 4)[1])[0]


def parse_object(path):
    """Return (funcs_dict, lsdas_dict) from one ELF relocatable object."""
    b = path.read_bytes()
    if b[:4] != b"\x7fELF":
        return {}, {}
    shoff = struct.unpack_from("<Q", b, 40)[0]
    size, count, names = struct.unpack_from("<HHH", b, 58)
    secs = [struct.unpack_from("<IIQQQQIIQQ", b, shoff + i * size) for i in range(count)]

    def text(base, off):
        return b[base + off : b.index(0, base + off)].decode()

    tabs = [s for s in secs if s[1] == 2]
    if not tabs:
        return {}, {}
    strs = secs[tabs[0][6]][4]
    syms = [struct.unpack_from("<IBBHQQ", b, tabs[0][4] + 24 * i) for i in range(tabs[0][5] // 24)]
    relas = {s[7]: s for s in secs if s[1] == 4}
    funcs, lsdas = {}, {}
    for i, s in enumerate(secs):
        sec_name = text(secs[names][4], s[0])
        if sec_name.startswith(".gcc_except_table."):
            lsdas[sec_name.removeprefix(".gcc_except_table.")] = b[s[4] : s[4] + s[5]]
            continue
        if not sec_name.startswith(".text"):
            continue
        rels = []
        if i in relas:
            r = relas[i]
            for o in range(r[4], r[4] + r[5], 24):
                off, info, add = struct.unpack_from("<QQq", b, o)
                sym = syms[info >> 32]
                name = text(strs, sym[0]) if sym[0] else text(secs[names][4], secs[sym[3]][0])
                name = name.removeprefix(".text.")
                rels.append((off, info & 0xFFFFFFFF, add, name))
        for y in syms:
            if y[3] == i and y[1] & 15 == 2 and y[5]:
                lo, hi = y[4], y[4] + y[5]
                funcs[text(strs, y[0])] = (
                    b[s[4] + lo : s[4] + hi],
                    [
                        {"offset": o - lo, "width": 8 if t == R_64 else 4, "kind": t, "addend": a, "symbol": n}
                        for o, t, a, n in rels
                        if lo <= o < hi
                    ],
                )
    return funcs, lsdas


def load_objects(folder):
    funcs, lsdas = {}, {}
    for p in sorted(Path(folder).glob("*.rcgu.o")):
        f, l = parse_object(p)
        for k, v in f.items():
            funcs.setdefault(k, v)
        for k, v in l.items():
            lsdas.setdefault(k, v)
    if not funcs:
        raise RuntimeError(f"no .rcgu.o functions found in {folder}")
    return funcs, lsdas


def build_into(out_dir):
    run = subprocess.run(
        ["sh", str(PACKET / "build.sh"), str(out_dir)],
        capture_output=True,
        text=True,
    )
    if run.returncode:
        raise RuntimeError(f"build.sh failed:\n{run.stderr[-3000:]}")
    return load_objects(out_dir)


def equal(target, va, body, rels):
    if target.fde.get(va) != va + len(body):
        return False
    return compare(body, target.body(va), rels)["relocation_qualified"]


def resolve(target, va, body, rels, built):
    """Describe and validate every relocation target in node #115."""
    out = []
    for r in rels:
        if r["kind"] == R_64:
            raise RuntimeError(f"absolute relocation in {va:#x}")
        dest = target.operand(va + r["offset"])
        sec = target.at(dest, 1)[0]
        row = {k: r[k] for k in ("offset", "width", "kind", "addend", "symbol")}
        row.update(destination=dest, section=sec)
        if r["kind"] == R_PLT32 and sec == ".plt":
            row["plt"] = True
        elif r["kind"] == R_PLT32:
            if dest not in target.fde:
                raise RuntimeError(f"{va:#x}+{r['offset']}: PLT32 target {dest:#x} is not an FDE start")
            row["callee_bytes"] = target.fde[dest] - dest
            if r["symbol"] in built:
                row["callee_equal"] = equal(target, dest, *built[r["symbol"]])
        elif r["kind"] in GOT_KINDS and sec == ".got":
            slot_info = target.got_imports.get(dest)
            if slot_info is None:
                raise RuntimeError(f"{va:#x}+{r['offset']}: GOT slot {dest:#x} has no .rela.dyn entry")
            kind_tag, val = slot_info
            if kind_tag == "SYMBOL":
                if val != r["symbol"]:
                    raise RuntimeError(f"{va:#x}+{r['offset']}: GOT symbol {val} != {r['symbol']}")
                row["got_import"] = val
            else:
                row["got_target"] = val
        else:
            raise RuntimeError(f"{va:#x}+{r['offset']}: unexpected relocation kind={r['kind']} section={sec}")
        out.append(row)
    return out


def check_operands(records):
    seen = {}
    for rec in records:
        for r in rec["relocations"]:
            if r.get("section") == ".got" and seen.setdefault(r["symbol"], r["destination"]) != r["destination"]:
                raise RuntimeError(f"GOT slot of {r['symbol']} changes at {rec['start']:#x}")


def build_records(target, built, lsdas):
    blob, offsets, records = bytearray(), {}, []
    for spec in json.loads((PACKET / "specs.json").read_text()):
        name = spec["symbol"]
        if name not in built:
            raise RuntimeError(f"symbol {name!r} not found in built objects")
        body, rels = built[name]
        lsda = lsdas.get(name)
        if lsda is None:
            raise RuntimeError(f"missing .gcc_except_table.{name}")
        digest = sha(body)
        if digest not in offsets:
            offsets[digest] = len(blob)
            blob += body
        for w in spec["windows"]:
            va = int(w["start"], 16)
            lsda_va = int(w["lsda"], 16)
            lsda_size = w["lsda_size"]
            if target.fde.get(va) != va + len(body):
                raise RuntimeError(f"extent mismatch at {va:#x}: target={target.fde.get(va)}, build={va + len(body)}")
            rows = resolve(target, va, body, rels, built)
            cmp = compare(body, target.body(va), rows)
            if not cmp["relocation_qualified"]:
                raise RuntimeError(
                    f"{va:#x}: {len(cmp['non_relocation_difference_offsets'])} non-relocation bytes differ"
                )
            target_lsda_sec, target_lsda = target.at(lsda_va, lsda_size)
            if target_lsda_sec != ".gcc_except_table" or target_lsda != lsda:
                raise RuntimeError(f"{va:#x}: LSDA at {lsda_va:#x} differs from build")
            records.append(
                {
                    "id": f"node115-re006-placed-insert-{va:x}",
                    "label": f"{spec['label']} ({w['start']})",
                    "component": spec["component"],
                    "dependency": None,
                    "start": va,
                    "end": va + len(body),
                    "symbol": name,
                    "source_offset": offsets[digest],
                    "source_body_sha256": digest,
                    "target_body_sha256": sha(target.body(va)),
                    "raw_equal_bytes": cmp["raw_equal_bytes"],
                    "relocation_bytes": cmp["relocation_bytes"],
                    "non_relocation_bytes": cmp["non_relocation_bytes"],
                    "equal_non_relocation_bytes": cmp["equal_non_relocation_bytes"],
                    "non_relocation_difference_offsets": cmp["non_relocation_difference_offsets"],
                    "lsda_va": lsda_va,
                    "lsda_bytes": lsda_size,
                    "lsda_sha256": sha(lsda),
                    "lsda_equal": True,
                    "relocations": rows,
                }
            )
    check_operands(records)
    doc = {"target_sha256": TARGET_SHA, "bodies_sha256": sha(bytes(blob)), "records": records}
    return doc, bytes(blob)


def verify(target, doc, blob, check_all_flips=False):
    if doc["target_sha256"] != TARGET_SHA:
        raise RuntimeError("record target digest")
    if sha(blob) != doc["bodies_sha256"]:
        raise RuntimeError("bodies.bin digest")
    starts = [r["start"] for r in doc["records"]]
    if len(set(starts)) != len(starts):
        raise RuntimeError("duplicate window")
    total_flips = 0
    for rec in doc["records"]:
        va, size = rec["start"], rec["end"] - rec["start"]
        if target.fde.get(va) != rec["end"]:
            raise RuntimeError(f"FDE extent differs at {va:#x}")
        body = blob[rec["source_offset"] : rec["source_offset"] + size]
        if sha(body) != rec["source_body_sha256"]:
            raise RuntimeError(f"body digest at {va:#x}")
        target_body = target.body(va)
        if sha(target_body) != rec["target_body_sha256"]:
            raise RuntimeError(f"target body digest at {va:#x}")
        cmp = compare(body, target_body, rec["relocations"])
        if not cmp["relocation_qualified"] or cmp["non_relocation_difference_offsets"]:
            raise RuntimeError(
                f"non-relocation bytes differ at {va:#x}: {len(cmp['non_relocation_difference_offsets'])}"
            )
        if rec["non_relocation_difference_offsets"]:
            raise RuntimeError(f"record claims non-empty diffs at {va:#x}")
        if cmp["raw_equal_bytes"] != rec["raw_equal_bytes"]:
            raise RuntimeError(f"raw-equal count at {va:#x}")
        if cmp["non_relocation_bytes"] != rec["non_relocation_bytes"]:
            raise RuntimeError(f"non-relocation count at {va:#x}")
        lsda_sec, lsda_bytes = target.at(rec["lsda_va"], rec["lsda_bytes"])
        if lsda_sec != ".gcc_except_table" or sha(lsda_bytes) != rec["lsda_sha256"]:
            raise RuntimeError(f"LSDA digest at {rec['lsda_va']:#x}")
        for r in rec["relocations"]:
            dest = r["destination"]
            if target.operand(va + r["offset"]) != dest:
                raise RuntimeError(f"destination at {va + r['offset']:#x}")
            if r["kind"] == R_PLT32 and r.get("plt"):
                if target.at(dest, 1)[0] != ".plt":
                    raise RuntimeError(f"plt slot at {va + r['offset']:#x}")
            elif r["kind"] == R_PLT32:
                if target.fde.get(dest) != dest + r["callee_bytes"]:
                    raise RuntimeError(f"callee at {va + r['offset']:#x}")
            elif r["kind"] in GOT_KINDS:
                if target.at(dest, 1)[0] != ".got":
                    raise RuntimeError(f"got slot at {va + r['offset']:#x}")
                slot_info = target.got_imports.get(dest)
                if slot_info is None:
                    raise RuntimeError(f"missing .rela.dyn entry for {dest:#x}")
                if "got_import" in r and slot_info != ("SYMBOL", r["got_import"]):
                    raise RuntimeError(f"got import mismatch at {dest:#x}")
                if "got_target" in r and slot_info != ("RELATIVE", r["got_target"]):
                    raise RuntimeError(f"got relative target mismatch at {dest:#x}")
        if check_all_flips:
            masked = {r["offset"] + k for r in rec["relocations"] for k in range(r["width"])}
            for i in range(size):
                if i in masked:
                    continue
                bad = bytearray(target_body)
                bad[i] ^= 1
                if compare(body, bytes(bad), rec["relocations"])["relocation_qualified"]:
                    raise RuntimeError(f"flipped non-relocation byte {i} accepted at {va:#x}")
                total_flips += 1
    check_operands(doc["records"])
    return total_flips


def controls(target, doc, blob):
    starts = [r["start"] for r in doc["records"]]

    def flip(d, b):
        b[40] ^= 1
        first = d["records"][0]
        d["bodies_sha256"] = sha(bytes(b))
        first["source_body_sha256"] = sha(bytes(b[: first["end"] - first["start"]]))

    def operand(d, test):
        return next(r for x in d["records"] for r in x["relocations"] if test(r))

    cases = {
        "flipped body byte": flip,
        "wrong target digest": lambda d, b: d.update(target_sha256="0" * 64),
        "shifted start": lambda d, b: d["records"][0].update(start=d["records"][0]["start"] + 16),
        "dropped relocation": lambda d, b: d["records"][0]["relocations"].pop(),
        "wrong callee size": lambda d, b: operand(d, lambda r: "callee_bytes" in r).update(callee_bytes=1),
        "wrong callee": lambda d, b: operand(d, lambda r: r["kind"] == R_PLT32).update(destination=starts[0]),
        "wrong got import": lambda d, b: operand(d, lambda r: "got_import" in r).update(got_import="wrong_sym"),
        "corrupted lsda digest": lambda d, b: d["records"][0].update(lsda_sha256="0" * 64),
        "duplicate window": lambda d, b: d["records"].append(d["records"][0]),
    }
    for name, change in cases.items():
        d, b = copy.deepcopy(doc), bytearray(blob)
        change(d, b)
        try:
            verify(target, d, bytes(b))
        except RuntimeError as e:
            print(f"control rejected: {name}: {e}")
        else:
            raise SystemExit(f"control accepted: {name}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--objects", help="verify post-ThinLTO objects from build.sh")
    ap.add_argument("--write", action="store_true", help="write bodies.bin and records.json from --objects")
    ap.add_argument("--rebuild", action="store_true", help="run build.sh twice (determinism) and verify")
    ap.add_argument("--self-test", action="store_true", help="run structural negative controls")
    args = ap.parse_args()

    target = Target()
    if args.objects:
        built, lsdas = load_objects(args.objects)
        doc, blob = build_records(target, built, lsdas)
        doc_bytes = (json.dumps(doc, indent=1) + "\n").encode()
        if args.write:
            (PACKET / "bodies.bin").write_bytes(blob)
            (PACKET / "records.json").write_bytes(doc_bytes)
        if (PACKET / "bodies.bin").read_bytes() != blob or (PACKET / "records.json").read_bytes() != doc_bytes:
            raise SystemExit("objects do not match committed bodies.bin / records.json")
        print(f"objects: {len(doc['records'])} windows match committed bodies.bin and records.json")

    if args.rebuild:
        with tempfile.TemporaryDirectory() as d1, tempfile.TemporaryDirectory() as d2:
            b1, l1 = build_into(d1)
            b2, l2 = build_into(d2)
            doc1, blob1 = build_records(target, b1, l1)
            doc2, blob2 = build_records(target, b2, l2)
            if blob1 != blob2 or doc1 != doc2:
                raise SystemExit("non-deterministic rebuild between two fresh directories")
            if (PACKET / "bodies.bin").read_bytes() != blob1:
                raise SystemExit("rebuild bodies.bin differs from committed bodies.bin")
            if (PACKET / "records.json").read_bytes() != (json.dumps(doc1, indent=1) + "\n").encode():
                raise SystemExit("rebuild records.json differs from committed records.json")
            print(f"rebuild: 2 independent builds identical ({len(doc1['records'])} windows, sha256={sha(blob1)})")

    doc = json.loads((PACKET / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_218_2334)
    blob = (PACKET / "bodies.bin").read_bytes()
    flips = verify(target, doc, blob, check_all_flips=True)
    if args.self_test:
        controls(target, doc, blob)
    recs = doc["records"]
    size = sum(r["end"] - r["start"] for r in recs)
    raw = sum(r["raw_equal_bytes"] for r in recs)
    non_rel = sum(r["non_relocation_bytes"] for r in recs)
    eq_non_rel = sum(r["equal_non_relocation_bytes"] for r in recs)
    diffs = sum(len(r["non_relocation_difference_offsets"]) for r in recs)
    print(
        f"{recs[0]['component']}: {len(recs)} windows, {size} bytes, {raw} raw-equal, "
        f"{eq_non_rel}/{non_rel} non-relocation bytes equal, {diffs} non-relocation diffs, "
        f"{flips} byte flips rejected"
    )
    for r in recs:
        print(
            f"  {r['start']:#x}..{r['end']:#x}: {r['end'] - r['start']} B, "
            f"raw={r['raw_equal_bytes']}, non-reloc={r['equal_non_relocation_bytes']}/{r['non_relocation_bytes']}, "
            f"relocs={len(r['relocations'])}, LSDA {r['lsda_va']:#x} ({r['lsda_bytes']} B) equal={r['lsda_equal']}"
        )
    calls = [r for x in recs for r in x["relocations"] if r["kind"] == R_PLT32 and not r.get("plt")]
    same = sum(bool(c.get("callee_equal")) for c in calls)
    open_ = {(r["destination"], r["callee_bytes"]) for r in calls if not r.get("callee_equal")}
    print(f"calls: {len(calls)}, of which {same} reach a callee this build also reproduces byte-equal")
    print("callees not reproduced here (stand-in inner): " + " ".join(f"{va:#x}/{sz}" for va, sz in sorted(open_)))


if __name__ == "__main__":
    main()
