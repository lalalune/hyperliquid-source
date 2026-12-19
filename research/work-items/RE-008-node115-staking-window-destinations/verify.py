#!/usr/bin/env python3
"""RE-008 #3928: do the relocation fields of every staking identity window point where their records say in node #115?

Static only; the binary is never executed. The audit is pinned to one main commit (`registry_commit` in records.json):
the byte-window registry (index, shards and inline rows) and every source and relocation file a staking row cites are
read as of that commit with `git cat-file`, so later registry edits do not change what is audited. Every
`component: staking`, `target: node115` row is audited. For each row this file re-derives from the pinned #115 bytes
and those files:

  digests       the target extent's SHA-256 and the cited source excerpt's SHA-256 equal the row's values;
  fields        a linear sweep of the #115 extent decodes to its end; every rel32 call or jump that leaves the window
                and every RIP-relative operand is a PC-relative field; a recorded field starts where a decoded field
                starts, and no decoded field without a record overlaps a recorded one;
  masks         offset-aligned rows with relocation records differ from #115 only inside recorded 4-byte fields;
                rows without records are raw-equal;
  destinations  each recorded field's symbol value S = P + value - addend and effective address E = P + 4 + value;
                a recorded `destination` must equal S or E;
  entries       a call, jmp, PC32 or PLT32 destination in .text is an FDE start;
  got           a GOTPCREL destination (or a decoded RIP operand into .got) is a GOT slot with a dynamic relocation,
                and a call into .plt reaches a stub that jumps through an imported slot; a recorded symbol for an
                imported slot equals the dynamic symbol (version suffix ignored).

Every PC-relative field of every audited row goes through `destinations`, `entries` and `got`. A field has one of
three origins: a relocation record (the row's cited file); `placed without record`, a decoded field of a row with
records that no record covers (its source bytes equal #115, so `masks` alone never sees it); or `raw-equal row`, a
decoded field of a row without records. Each function reached by a call, jump, PC32 or a RELATIVE GOT slot
is classed by how much of its FDE extent those windows cover: full, entry (a window holds the entry byte), partial or
none. Each control mutates the snapshot or the bytes in memory and must be
rejected by the check named for it.

    python3 research/work-items/RE-008-node115-staking-window-destinations/verify.py          # recompute, compare
    python3 research/work-items/RE-008-node115-staking-window-destinations/verify.py --write  # rewrite records.json
    python3 research/work-items/RE-008-node115-staking-window-destinations/verify.py --write --commit <sha>  # re-pin
"""

import argparse
import bisect
import collections
import copy
import hashlib
import importlib.util
import json
import struct
import subprocess
import sys
from pathlib import Path

from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
RECORDS = HERE / "records.json"
spec = importlib.util.spec_from_file_location(
    "second_write", ROOT / "research/work-items/RE-008-node115-link-staking-second-write-exits/verify.py")
L = importlib.util.module_from_spec(spec)
spec.loader.exec_module(L)
ALIGNED = "offset-aligned"
WAVE2 = "research/work-items/RE-009-i3928-staking-relocations-wave2-115/"
GOTPCREL = (9, 41, 42)
DIRECT = (2, 4, "call", "jmp")


class CheckFailed(ValueError):
    def __init__(self, check, msg):
        super().__init__(f"[{check}] {msg}")
        self.check = check


def require(cond, check, msg):
    if not cond:
        raise CheckFailed(check, msg)


def h(v):
    return f"{v:#x}"


class Blobs:
    """Repository files as of one commit (`git cat-file --batch`)."""

    def __init__(self, commit):
        self.commit, self.cache = commit, {}
        self.proc = subprocess.Popen(["git", "cat-file", "--batch"], cwd=ROOT, stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE)

    def get(self, path, keep=True):
        if path in self.cache:
            return self.cache[path]
        self.proc.stdin.write(f"{self.commit}:{path}\n".encode())
        self.proc.stdin.flush()
        head = self.proc.stdout.readline().split()
        require(len(head) == 3 and head[1] == b"blob", "registry", f"{path} is not a file at {self.commit[:10]}")
        data = self.proc.stdout.read(int(head[2]))
        self.proc.stdout.read(1)
        if keep:
            self.cache[path] = data
        return data


BLOBS = None


def resolve(path, pointer):
    d = json.loads(BLOBS.get(path))
    for k in pointer:
        d = d[k]
    return d


def source_excerpt(row):
    s = row["source"]
    data = BLOBS.get(s["path"])
    if s.get("encoding") == "hex":
        data = bytes.fromhex(data.decode("ascii"))
    b = s.get("offset", 0)
    return data[b:b + s.get("length", row["end"] - row["start"])]


def section_of(img, va):
    for s in img.secs:
        if s["address"] and s["address"] <= va < s["address"] + s["size"]:
            return s["name"]
    return None


def decoded_fields(img, row, tgt):
    """(offset, kind, destination) of every rel32 call or jump leaving the window and every RIP-relative operand,
    from a linear sweep of the #115 bytes. A RIP displacement is always 4 bytes (capstone reports 2 for some
    0x66-prefixed SSE forms)."""
    start, end = row["start"], row["end"]
    out, last = [], start
    for i in img.md.disasm(tgt, start):
        last = i.address + i.size
        for op in i.operands:
            if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
                out.append((i.address - start + i.disp_offset, "rip", i.address + i.size + op.mem.disp))
        if i.mnemonic == "call" or i.mnemonic.startswith("j"):
            op = i.operands[0]
            if op.type == X86_OP_IMM and not start <= op.imm < end:
                require(i.imm_size == 4, "fields", f"{row['id']}: {i.imm_size}-byte branch at {i.address:#x} leaves it")
                out.append((i.address - start + i.imm_offset, "call" if i.mnemonic == "call" else "jmp", op.imm))
    require(last == end, "fields", f"{row['id']}: linear sweep stops at {last:#x}, window ends at {end:#x}")
    return out


def fields_of(img, row, tgt):
    """(offset, kind, S, E, recorded destination, recorded symbol, relaxation, origin) for each PC-relative field:
    the relocation records, then the decoded fields that no record covers."""
    start = row["start"]
    out, decoded = [], decoded_fields(img, row, tgt)
    if row["relocation_rows"] is None:
        return [(off, kind, t, t, None, None, None, "raw-equal row") for off, kind, t in decoded]
    for r in row["relocation_rows"]:
        off, a = r["offset"], r.get("addend", -4)
        v, = struct.unpack_from("<i", tgt, off)
        out.append((off, r.get("kind", r.get("type")), start + off + v - a, start + off + 4 + v,
                    r.get("destination"), r.get("symbol"), r.get("relaxation"), "relocation record"))
    starts = {f[0] for f in out}
    covered = {o for f in out for o in range(f[0], f[0] + 4)}
    found = {off for off, _, _ in decoded}
    require(starts <= found | {f[0] for f in out if f[1] not in (2, 4, 9, 41, 42)}, "fields",
            f"{row['id']}: records at {sorted(h(o) for o in starts - found)[:4]} start no decoded field")
    for off, kind, t in decoded:
        if off in starts:
            continue
        require(not covered & set(range(off, off + 4)), "fields", f"{row['id']} +{off:#x}: decoded field overlaps a "
                "record that starts elsewhere")
        out.append((off, kind, t, t, None, None, None, "placed without record"))
    return out


def plt_slot(img, a):
    """GOT slot that the PLT stub at `a` jumps through (first `jmp [rip+X]` among its first three instructions)."""
    for i in list(img.md.disasm(img.read(a, 32), a))[:3]:
        op = i.operands[0] if i.operands else None
        if i.mnemonic == "jmp" and op is not None and op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
            return i.address + i.size + op.mem.disp
    return None


def classify(img, kind, s, e, relax):
    """Destination class of one field and the address it names."""
    if kind == "rip" and section_of(img, e) in (".got", ".got.plt"):
        kind = 9
    if kind in DIRECT and section_of(img, s) in (".plt", ".plt.sec", ".plt.got"):
        slot = plt_slot(img, s)
        r = img.slot(slot) if slot is not None else None
        require(r is not None and r[0] in ("JUMP_SLOT", "GLOB_DAT"), "got", f"PLT stub {s:#x} has no imported slot")
        return "plt-" + r[0], r[1]
    if kind in GOTPCREL and not relax:
        r = img.slot(e)
        require(section_of(img, e) in (".got", ".got.plt") and r is not None, "got",
                f"GOTPCREL destination {e:#x} is not a GOT slot with a dynamic relocation")
        if r[0] == "RELATIVE":
            return ("got-relative-fn" if r[1] in img.by_start else "got-relative-data"), r[1]
        return "got-" + r[0], r[1]
    a = s if kind in DIRECT else e
    sec = section_of(img, a)
    if sec == ".text":
        require(kind not in DIRECT or a in img.by_start, "entries", f"{kind} destination {a:#x} is not an FDE start")
        return ("fn" if a in img.by_start else "text"), a
    return "data:" + str(sec), a


def audit(img, snap):
    res = {"windows": collections.Counter(), "fields": collections.Counter(), "recorded": collections.Counter(),
           "field_sources": collections.Counter(), "placed_without_record": collections.Counter(), "per_window": {},
           "rows_with_fields_placed_without_record": 0, "placed_without_record_by_source_file": collections.Counter(),
           "placed_without_record_listed_in_wave2_specs": 0}
    reached, origins = collections.defaultdict(list), collections.defaultdict(set)
    for row in snap["windows"]:
        if row.get("comparison_mode", ALIGNED) != ALIGNED:
            res["windows"]["skipped " + row["comparison_mode"]] += 1
            continue
        start, end = row["start"], row["end"]
        tgt, src = img.read(start, end - start), source_excerpt(row)
        require(hashlib.sha256(tgt).hexdigest() == row["target_body_sha256"], "digests", f"{row['id']}: target")
        require(hashlib.sha256(src).hexdigest() == row["source"]["body_sha256"] and len(src) == len(tgt), "digests",
                f"{row['id']}: source")
        diffs = {i for i in range(len(tgt)) if src[i] != tgt[i]}
        fields = fields_of(img, row, tgt)
        if row["relocation_rows"] is None:
            require(not diffs, "masks", f"{row['id']}: {len(diffs)} raw differences and no relocation records")
            res["windows"]["raw-equal, fields decoded from #115"] += 1
        else:
            masked = {o for f in fields if f[7] == "relocation record" for o in range(f[0], f[0] + 4)}
            require(not diffs - masked, "masks", f"{row['id']}: differences outside fields {sorted(diffs - masked)[:4]}")
            res["windows"]["relocation records"] += 1
            unrec = [f[0] for f in fields if f[7] == "placed without record"]
            res["rows_with_fields_placed_without_record"] += bool(unrec)
            if unrec:
                res["placed_without_record_by_source_file"][row["source"]["path"]] += len(unrec)
            if unrec and row["source"]["path"] == WAVE2 + "placed.bin":
                listed = {e[0] for e in json.loads(BLOBS.get(WAVE2 + "specs.json")).get(row["id"], [])}
                res["placed_without_record_listed_in_wave2_specs"] += sum(o in listed for o in unrec)
        for off, kind, s, e, dest, sym, relax, origin in fields:
            res["field_sources"][origin] += 1
            if dest is not None and not relax:
                d = int(dest, 16) if isinstance(dest, str) else dest
                require(d in (s, e), "destinations", f"{row['id']} +{off:#x}: recorded {d:#x}, #115 gives {s:#x}/{e:#x}")
                res["recorded"]["destination = S" if d == s else "destination = E"] += 1
            cls, a = classify(img, kind, s, e, relax)
            if cls in ("got-GLOB_DAT", "got-JUMP_SLOT", "plt-JUMP_SLOT", "plt-GLOB_DAT") and sym:
                require(sym.split("@")[0] == a.split("@")[0], "got", f"{row['id']} +{off:#x}: symbol {sym} != {a}")
                res["recorded"]["imported symbol = dynamic symbol"] += 1
            elif sym:
                res["recorded"]["symbol not checkable (local destination)"] += 1
            res["fields"][("relaxed " if relax else "") + cls] += 1
            if origin == "placed without record":
                res["placed_without_record"][cls] += 1
            if cls in ("fn", "got-relative-fn"):
                reached[a].append((row["id"], off))
                origins[a].add(origin)
        res["per_window"][row["id"]] = [h(start), end - start, len(fields), len(diffs),
                                        sum(f[7] == "placed without record" for f in fields)]
    known = snap["destination_windows"]
    res["callees"], res["callee_cover"], res["callees_not_fully_covered"] = len(reached), collections.Counter(), {}
    res["callees_reached_only_by_fields_placed_without_record"] = sum(o == {"placed without record"}
                                                                      for o in origins.values())
    for a, sites in sorted(reached.items()):
        f = img.by_start[a]
        ws = [(w, int(b, 16), int(c, 16)) for w, b, c in known.get(h(a), [])]
        covered = sum(min(c, f["end"]) - max(b, a) for _, b, c in ws)
        cls = ("full" if covered == f["end"] - a else "entry" if any(b <= a < c for _, b, c in ws)
               else "partial" if covered else "none")
        res["callee_cover"][cls] += 1
        if cls != "full":
            res["callees_not_fully_covered"][h(a)] = {"fde_bytes": f["end"] - a, "covered_bytes": covered, "cover": cls,
                                                      "fields": sorted([w, h(o)] for w, o in sites)}
    res["fields_to_callees_not_fully_covered"] = sum(len(v["fields"])
                                                     for v in res["callees_not_fully_covered"].values())
    for k in ("windows", "fields", "recorded", "field_sources", "placed_without_record",
              "placed_without_record_by_source_file", "callee_cover"):
        res[k] = dict(res[k])
    return res, reached


# ------------------------------------------------------------------------------------------------ registry
def registry_rows(stats):
    """Every window row of the byte-window registry at the pinned commit, joined like byte_progress.load_registry."""
    index = json.loads(BLOBS.get("research/byte-windows.json", keep=False))
    require(index.get("schema_version") == 1 and isinstance(index.get("shards", []), list), "registry", "index schema")
    stats["shards"] = len(index.get("shards", []))
    for path in index.get("shards", []):
        shard = json.loads(BLOBS.get(path, keep=False))
        require(shard.get("schema_version") == 1, "registry", f"shard schema {path}")
        yield from shard["windows"]
    yield from index.get("windows", [])


def snapshot(img):
    """The staking rows and, for each function their fields reach, the offset-aligned node115 windows (any component)
    that intersect its FDE extent."""
    rows, aligned, stats = [], [], collections.Counter()
    for w in registry_rows(stats):
        stats["rows"] += 1
        if w.get("target") != "node115":
            continue
        if w.get("comparison_mode", ALIGNED) == ALIGNED:
            aligned.append((w["start"], w["end"], w["id"]))
        if w.get("component") == "staking":
            rows.append({k: w[k] for k in ("id", "start", "end", "target_body_sha256", "source") if k in w}
                        | {"comparison_mode": w.get("comparison_mode", ALIGNED), "relocations": w.get("relocations")})
    rows.sort(key=lambda r: (r["start"], r["id"]))
    snap = load_rows({"windows": rows, "destination_windows": {},
                      "registry": dict(stats) | {"node115 offset-aligned rows": len(aligned)}})
    _, reached = audit(img, snap)
    aligned.sort()
    starts = [w[0] for w in aligned]
    for a in sorted(reached):
        end, i, hits = img.by_start[a]["end"], max(bisect.bisect_right(starts, a) - 1, 0), []
        while i < len(aligned) and aligned[i][0] < end:
            if aligned[i][1] > a:
                hits.append([aligned[i][2], h(aligned[i][0]), h(aligned[i][1])])
            i += 1
        snap["destination_windows"][h(a)] = hits
    return snap


def load_rows(snap):
    """Attach each row's relocation records (read from the cited file) as `relocation_rows`."""
    for row in snap["windows"]:
        ref = row.get("relocations")
        rows = resolve(ref["path"], ref["pointer"]) if ref else None
        row["relocation_rows"] = [rows] if isinstance(rows, dict) else rows
    return snap


# ------------------------------------------------------------------------------------------------ controls
def first(snap, pred):
    for row in snap["windows"]:
        if row.get("comparison_mode", ALIGNED) == ALIGNED and row["relocation_rows"]:
            for r in row["relocation_rows"]:
                if pred(row, r):
                    return row, r
    raise CheckFailed("controls", "no row for a control")


def control_cases(img, snap):
    """name -> (mutated image, mutated snapshot, check that must reject it)."""
    cases = {}
    s = copy.deepcopy(snap)
    row = next(r for r in s["windows"] if r.get("comparison_mode", ALIGNED) == ALIGNED)
    d = bytearray(img.data)
    d[img.off(row["start"])] ^= 1
    m = copy.copy(img)
    m.data = bytes(d)
    cases[f"target_byte_flip_{row['id']}"] = (m, s, "digests")
    s = copy.deepcopy(snap)
    row, r = first(s, lambda row, r: r.get("width", 4) == 4 and source_excerpt(row)[r["offset"]:r["offset"] + 4]
                   != img.read(row["start"] + r["offset"], 4))
    row["relocation_rows"].remove(r)
    cases[f"relocation_record_dropped_{row['id']}"] = (img, s, "masks")
    s = copy.deepcopy(snap)
    row, r = first(s, lambda row, r: r.get("kind", r.get("type")) == 4)
    r["offset"] += 1
    cases[f"relocation_record_offset_plus_1_{row['id']}"] = (img, s, "fields")
    s = copy.deepcopy(snap)
    row, r = first(s, lambda row, r: r.get("destination") is not None and not r.get("relaxation"))
    d0 = int(r["destination"], 16) if isinstance(r["destination"], str) else r["destination"]
    r["destination"] = h(d0 + 1)
    cases[f"recorded_destination_plus_1_{row['id']}"] = (img, s, "destinations")
    s = copy.deepcopy(snap)
    row, r = first(s, lambda row, r: r.get("kind", r.get("type")) == 4)
    r.pop("destination", None)
    r["addend"] = r.get("addend", -4) + 1
    cases[f"plt32_addend_plus_1_{row['id']}"] = (img, s, "entries")
    s = copy.deepcopy(snap)
    row, r = first(s, lambda row, r: r.get("kind", r.get("type")) == 4)
    r.pop("destination", None)
    r["kind"] = r["type"] = 9
    cases[f"plt32_read_as_gotpcrel_{row['id']}"] = (img, s, "got")
    s = copy.deepcopy(snap)
    row, r = first(s, lambda row, r: r.get("kind", r.get("type")) in GOTPCREL and not r.get("relaxation")
                   and r.get("symbol") and (img.slot(row_e(r, row, img)) or ("",))[0] == "GLOB_DAT")
    r["symbol"] = r["symbol"] + "_x"
    cases[f"got_symbol_renamed_{row['id']}"] = (img, s, "got")
    return cases


def row_e(r, row, img):
    v, = struct.unpack_from("<i", img.read(row["start"] + r["offset"], 4))
    return row["start"] + r["offset"] + 4 + v


def controls(img, snap):
    out = {}
    for name, (m, s, want) in control_cases(img, snap).items():
        try:
            audit(m, s)
            got = "UNDETECTED"
        except CheckFailed as e:
            got = e.check
        out[name] = {"rejected_by": got, "expected": want}
    bad = {k: v for k, v in out.items() if v["rejected_by"] != v["expected"]}
    require(not bad, "controls", f"controls not rejected by their own check: {bad}")
    require({v["expected"] for v in out.values()} == {"digests", "fields", "masks", "destinations", "entries", "got"},
            "controls", "a check has no control")
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--commit", help="with --write: pin the audit to this main commit instead of records.json's")
    a = ap.parse_args()
    require(a.write or not a.commit, "records", "--commit only re-pins together with --write")
    global BLOBS
    commit = a.commit or json.loads(RECORDS.read_text())["registry_commit"]
    commit = subprocess.run(["git", "rev-parse", "--verify", commit + "^{commit}"], cwd=ROOT, capture_output=True,
                            text=True, check=True).stdout.strip()
    BLOBS = Blobs(commit)
    img = L.Image((ROOT / "artifacts/node/115/hl-node").read_bytes())
    snap = snapshot(img)
    res, _ = audit(img, snap)
    res = {"target_sha256": L.PIN, "registry_commit": commit, "registry": snap["registry"], **res}
    res["controls"] = controls(img, snap)
    if a.write:
        RECORDS.write_text(json.dumps(res, indent=1, sort_keys=True) + "\n")
        print(f"wrote {RECORDS.relative_to(ROOT)}")
        return 0
    require(json.loads(RECORDS.read_text()) == json.loads(json.dumps(res)), "records",
            "records.json differs from the recomputed result")
    print(f"ok: {sum(res['windows'].values())} staking windows ({res['windows']}); {sum(res['fields'].values())} "
          f"fields ({res['field_sources']}) reach their recorded destinations, calls reach FDE starts, GOT symbols "
          f"match ({res['recorded']}); fields placed without record by class: {res['placed_without_record']}; "
          f"{res['callees']} callees, cover at {commit[:10]}: {res['callee_cover']}, "
          f"{res['fields_to_callees_not_fully_covered']} fields reach the {len(res['callees_not_fully_covered'])} "
          f"not fully covered; "
          f"{len(res['controls'])} controls rejected by their own checks")
    return 0


if __name__ == "__main__":
    sys.exit(main())
