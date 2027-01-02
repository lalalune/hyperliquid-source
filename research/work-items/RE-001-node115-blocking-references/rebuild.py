"""Resolve common node #115 blocking references using separate capture functions."""
import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import re
import runpy
import struct
import sys

import capstone as cs

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from bole_rate115 import load_image
from byte_progress import compare

PREV = HERE.parent / "RE-001-node115-foundation-blocking"
P = runpy.run_path(str(PREV / "verify.py"))
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BASE = "756cc72fb81b154363fa9dc28437a46e7bba67500c32f1b3d04238487be062d9"
ANCHORS = ((0x269ae20, 0x269ab70), (0x4e35990, 0x4e35e90))
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True
# The order of the runtime operands is the same in both regions. The larger
# capture uses three more TLS loads. Two application calls and setup vary.
ROLES = """site scheduler tls std_location access_error work display format site panic_fmt
destroy register work accessor destroy register scoped reset_location reset_message
runtime_location runtime_message panic_fmt access_location runtime_drop cleanup
worker_drop unwind cleanup""".split()


def sha(raw):
    return sha256(raw).hexdigest()


def sequence(extra):
    return [role for i, name in enumerate(ROLES)
            for role in ([name, "tls"] if extra and i in (11, 13, 15) else [name])]


def refs(raw, start):
    end = start
    for ins in MD.disasm(raw, start):
        end = ins.address + ins.size
        for op in ins.operands:
            if op.type == cs.x86.X86_OP_MEM and op.mem.base == cs.x86.X86_REG_RIP:
                yield ins.address, (9 if ins.mnemonic == "call" else 2), end + ins.disp
            elif op.type == cs.x86.X86_OP_IMM and (ins.mnemonic == "call" or
                                                   (ins.mnemonic == "mov" and op.imm < 0)):
                yield ins.address, (4 if ins.mnemonic == "call" else 22), op.imm
    if not (end == start + len(raw)):
        raise AssertionError()


def calibrate(im):
    groups, witnesses = [], []
    for pair in ANCHORS:
        common = {}
        for a, n in zip(pair, (629, 686), strict=True):
            if not (a not in P["DISPATCH"] and im.exact_fde(a)[1] == a+n):
                raise AssertionError()
            raw = P["read"](im, a, n)
            edges = list(refs(raw, a))
            # Capture creation before entering Tokio and buffer cleanup before unwinding.
            if not (edges[0][1:] == (9, 0x64e61d0) and edges[-3][1:] == (9, 0x64df4a0)):
                raise AssertionError()
            work = set()
            for name, (pc, k, dest) in zip(sequence(n == 686), edges[1:-3]+edges[-2:], strict=True):
                if name in ("scheduler", "work"):
                    if not (k == 4 and dest in im.fde_ends):
                        raise AssertionError()
                    if name == "work":
                        work.add(dest)
                else:
                    if not (common.setdefault(name, (k, dest)) == (k, dest)):
                        raise AssertionError()
            if not (len(work) == 1 and len(common) == 20):
                raise AssertionError()
            witnesses.append(dict(start=a, end=a+n, sha256=sha(raw), refs=edges))
        if not (im.location(common["site"][1], im.relative()) == ("base/src/u.rs", 531, 9)):
            raise AssertionError()
        if not (common["tls"] == (22, -0x1130)):
            raise AssertionError()
        groups.append(common)
    if not ({k for k in groups[0] if groups[0][k] != groups[1][k]} == {
        "site", "display", "std_location", "reset_message", "reset_location"}):
        raise AssertionError()
    return groups, witnesses


def survey(im, groups):
    # All three independently located copies of u.rs:531:9. Verify a decoded
    # RIP-relative load from the FDE start before counting a byte-pattern hit.
    locs = {d["site"][1] for d in groups} | {0x648f2e8}
    if not (all(im.location(a, im.relative()) == ("base/src/u.rs", 531, 9) for a in locs)):
        raise AssertionError()
    base, text = im.text_bytes()
    calls = []
    pattern = re.compile(rb"[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]")
    for a in sorted(im.fde_ends):
        end = im.fde_ends[a]
        if a in P["DISPATCH"] or not base <= a < end <= base+len(text):
            continue
        body = text[a-base:end-base]
        if not any(m.start()+7 <= len(body) and
                   a+m.start()+7+struct.unpack_from("<i", body, m.start()+3)[0] in locs
                   for m in pattern.finditer(body)):
            continue
        edges = list(refs(body, a))
        site, = {d for _, k, d in edges if k == 2 and d in locs}
        shared = [sorted(role for role, edge in g.items() if edge in {(k, d) for _, k, d in edges})
                  for g in groups]
        calls.append(dict(start=a, end=end, sha256=sha(body), site=site, shared=shared))
    counts = Counter(tuple(map(len, row["shared"])) for row in calls)
    if not (counts == {(20, 15): 11, (15, 15): 1, (15, 20): 19}):
        raise AssertionError()
    print("Disjoint FDEs by shared destinations", dict(counts))
    return calls


def place(raw, a, fields, group, shift=None):
    code = bytearray(raw)
    for j, f in enumerate(fields):
        if f["role"] not in group:
            continue
        pos = f["offset"]
        kind, d = group[f["role"]]
        if not (kind == f["kind"] and raw[pos:pos+4] == bytes(4)):
            raise AssertionError()
        if j == shift:
            d += 8
        if kind == 22:
            # GOTTPOFF initial-exec to local-exec MOV, keeping the original register.
            rex, op, mod = raw[pos-3:pos]
            if not ((rex, op, mod) in [(0x4c, 0x8b, 0x25), (0x48, 0x8b, 0x0d)]):
                raise AssertionError()
            code[pos-3:pos] = bytes((0x49 if rex == 0x4c else 0x48, 0xc7, 0xc0 | ((mod >> 3) & 7)))
        else:
            d -= a + pos + 4
        struct.pack_into("<i", code, pos, d)
    return code


def prepare(im, directory, registry, groups):
    functions, _ = P["sources"](directory / "64")
    rows = []
    for a in sorted(P["DISPATCH"]):
        w = registry[a]
        n = im.exact_fde(a)[1]-a
        if not (w["end"] == a+n and w["component"] == "foundation" and "dependency" not in w):
            raise AssertionError()
        marker, work, _ = P["SHAPES"][n]
        hits = [(name, owner, sec) for name, owner, sec in functions if marker in name and len(owner.data[sec]) == n]
        if not (hits):
            raise AssertionError()
        prepared = []
        for _, owner, sec in hits:
            raw = owner.data[sec]
            fields = []
            for name, (pos, kind, add, (label, _, _)) in zip(sequence(n == 556), owner.operands(sec), strict=True):
                if not (add == -4 and kind in (2, 4, 9, 22)):
                    raise AssertionError()
                if name == "scheduler":
                    if not ("with_scheduler17h" in label):
                        raise AssertionError()
                if name == "work":
                    if not (work in label):
                        raise AssertionError()
                if kind == 22:
                    if not ("7context7CONTEXT" in label):
                        raise AssertionError()
                fields.append(dict(offset=pos, kind=kind, role=name))
            prepared.append((raw, fields))
        raw, fields = prepared[0]
        if not (all(q == prepared[0] for q in prepared)):
            raise AssertionError()
        if not (sha(raw) == w["source"]["body_sha256"]):
            raise AssertionError()
        region = min(range(2), key=lambda i: min(abs(a-b) for b in ANCHORS[i]))
        if not (min(abs(a-b) for b in ANCHORS[region]) < 0x20000):
            raise AssertionError()
        placed = place(raw, a, fields, groups[region])
        wrong = place(raw, a, fields, groups[1-region])
        rows.append((w, region, raw, placed, wrong, fields))
    return rows


def replay(im, directory, registry):
    # Compare by address because previously registered dependency rows can
    # move from records to rechecked. Retain the old and current registrations.
    saved = json.loads((PREV / "records.json").read_bytes())
    live, code = P["verify"](im, directory)
    if not (code == bytes.fromhex((PREV / "rebuilt.hex").read_text())):
        raise AssertionError()
    if not (saved["target_sha256"] == live["target_sha256"] == TARGET):
        raise AssertionError()
    if not (saved["context"] == live["context"]):
        raise AssertionError()

    def by_address(doc):
        all_rows = doc["records"] + doc["rechecked"]
        index = {r["start"]: r for r in all_rows}
        if not (len(index) == len(all_rows) == 55):
            raise AssertionError()
        return index

    prior, now = by_address(saved), by_address(live)
    tracked = {}
    for a, row in prior.items():
        fresh = now[a].copy()
        if "prior_id" not in row and "prior_id" in fresh:
            if not (row["dependency"] and fresh["prior_id"] == registry[a]["id"]):
                raise AssertionError()
            tracked[hex(a)] = fresh.pop("prior_id")
        if not (json.loads(json.dumps(fresh)) == row):
            raise AssertionError()
    if not (len(tracked) == 21):
        raise AssertionError()
    print("Replayed", len(code), sha(code), "subsequent registrations", len(tracked))
    return prior, tracked


def evaluate(im, prepared, groups, prior):
    blob, records, old = bytearray(), [], []
    counts, totals = Counter(), Counter()
    for w, region, raw, placed, wrong, fields in prepared:
        a, end = w["start"], w["end"]
        native = P["read"](im, a, end-a)
        r = prior[a]
        if not (sha(native) == r["target_body_sha256"] == w["target_body_sha256"]):
            raise AssertionError()
        if not (sha(raw) == r["source_body_sha256"] and compare(raw, native, r["relocations"]) == r["comparison"]):
            raise AssertionError()
        pending = []
        group = groups[region]
        for f, m, binding in zip(fields, r["relocations"], r["bindings"], strict=True):
            pos, name = f["offset"], f["role"]
            if not (m["offset"] == pos == binding["offset"] and m["kind"] == f["kind"]):
                raise AssertionError()
            f["observed"] = binding["destination"]
            if name in ("scheduler", "work"):
                if not (m["kind"] == 4 and raw[pos:pos+4] == placed[pos:pos+4] == bytes(4)):
                    raise AssertionError()
                pending.append(m)
            else:
                f["predicted"] = group[name][1]
                if not (f["predicted"] == f["observed"]):
                    raise AssertionError()
        if not (len(pending) == 3):
            raise AssertionError()
        good, bad = compare(placed, native, pending), compare(wrong, native, pending)
        if not (good["relocation_qualified"] and not bad["relocation_qualified"]):
            raise AssertionError()
        for j, f in enumerate(fields):
            if "predicted" in f:
                shifted = place(raw, a, fields, group, shift=j)
                check = compare(shifted, native, pending)
                if not (not check["relocation_qualified"]):
                    raise AssertionError()
                f["shifted_differences"] = check["non_relocation_difference_offsets"]
                counts[f["kind"]] += 1
        records.append(dict(id=w["id"], start=a, end=end, region=region, plan=fields, unlinked_sha256=sha(raw),
                            source_body_sha256=sha(placed), source_offset=len(blob), target_body_sha256=sha(native),
                            prior_index=len(old), comparison=good, relocations=pending, swapped_hex=wrong.hex(),
                            swapped=bad))
        old.append(w)
        blob.extend(placed)
        totals.update(before=r["comparison"]["raw_equal_bytes"], after=good["raw_equal_bytes"],
                      bytes=len(raw), remaining=len(pending), placed=len(fields)-len(pending))
    print("By relocation kind", dict(counts), dict(totals))
    if not (len(old) == 20 and totals["placed"] == 503 and totals["remaining"] == 60):
        raise AssertionError()
    return dict(totals=totals, counts=counts, records=records), old, blob


def main():
    if not __debug__:
        raise RuntimeError("assertions required")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("registry", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    im = load_image()
    if not (sha(im.blob) == TARGET and sha(args.registry.read_bytes()) == BASE):
        raise AssertionError()
    registry = {w["start"]: w for w in json.loads(args.registry.read_bytes())["windows"] if w["target"] == "node115"}
    groups, witnesses = calibrate(im)
    callers = survey(im, groups)
    prepared = prepare(im, args.directory, registry, groups)
    prior, tracked = replay(im, args.directory, registry)
    report, previous, blob = evaluate(im, prepared, groups, prior)
    report.update(target_sha256=TARGET, base_sha256=BASE, witnesses=witnesses,
                  groups=groups, survey=callers, subsequent=tracked)
    for name, obj in [("comparison.json", report), ("previous.json", previous), ("placed.bin", blob)]:
        data = bytes(blob) if obj is blob else (json.dumps(obj, sort_keys=True, separators=(",", ":")) + "\n").encode()
        print(sha(data), name)
        if args.output:
            args.output.mkdir(exist_ok=True, parents=True)
            (args.output / name).write_bytes(data)
        else:
            if not ((HERE / name).read_bytes() == data):
                raise AssertionError()


if __name__ == "__main__":
    main()
