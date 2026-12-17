"""RE-002 #3929. Unlinked Rust dependency templates in previously uncovered #115 FDEs."""
from bisect import bisect_left
from collections import Counter, defaultdict
from functools import lru_cache
import json
from pathlib import Path
import runpy
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, digest, require
from elf_index import sections
from fde_extents import fde_extents

BASE = "58928f88f7058a3ea4f8a9f736ca8841e98dd3a156b18730dd9cb4f7885df5e3"
NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
DEPS = {"rust-alloc", "rust-std", "rust-core", "vendored-crates"}
scan = runpy.run_path(str(ROOT / "research/work-items/RE-002-node115-deps-wave-islands/scan.py"))


def encode(obj):
    return json.dumps(obj, separators=(",", ":"), sort_keys=True).encode() + b"\n"


def pinned_blob(path, sha):
    # Inputs regenerated after this selection keep their pinned bytes in git history.
    try:
        revs = subprocess.run(["git", "-C", str(ROOT), "log", "--format=%H", "--", path],
                              capture_output=True, check=True, text=True).stdout.split()
    except (OSError, subprocess.CalledProcessError):
        return b""
    for rev in revs:
        blob = subprocess.run(["git", "-C", str(ROOT), "show", f"{rev}:{path}"],
                              capture_output=True).stdout
        if digest(blob) == sha:
            return blob
    return b""


@lru_cache(8)
def archive(path, sha, encoding):
    raw = (ROOT / path).read_bytes()
    if digest(raw) != sha:
        raw = pinned_blob(path, sha)
    require(digest(raw) == sha, path)
    if encoding == "json":
        return json.loads(raw)
    if encoding == "hex":
        return bytes.fromhex(raw.decode("ascii"))
    require(encoding == "binary", "source encoding")
    return raw


def follow(ref, pins):
    p = ref["path"]
    obj = archive(p, pins[p], "json")
    for key in ref["pointer"]:
        obj = obj[key]
    return obj


def compiler(w, pins):
    src = w["source"]
    n, off = w["end"] - w["start"], src["offset"]
    raw = archive(src["path"], pins[src["path"]], src["encoding"])[off:off+n]
    require(len(raw) == n and digest(raw) == src["body_sha256"], "compiler digest")
    ref = w["relocations"]
    rec = follow(dict(ref, pointer=ref["pointer"][:-1]), pins)
    require(rec["start"] == w["start"] and rec["end"] == w["end"]
            and rec["source_body_sha256"] == digest(raw) and rec["source_offset"] == off, "source record")
    shape = tuple(sorted((f["offset"], f.get("kind", f.get("type")), f["addend"])
                         for f in rec["relocations"]))
    if not shape or any(f.get("width", 4) != 4 or "relaxation" in f for f in rec["relocations"]):
        return None
    if any(k not in (2, 4, 9) or raw[i:i+4] != bytes(4) for i, k, _ in shape):
        return None
    if n - 4*len(shape) < 96 or 16*len(shape) > n:
        return None
    return raw, shape


def fields(shape):
    return [dict(offset=i, kind=k, addend=add) for i, k, add in shape]


def eligible(base, frames):
    intervals = sorted((w["start"], w["end"]) for w in base["windows"])
    by_length = defaultdict(list)
    for a, f in frames.items():
        b = f["end"]
        i = bisect_left(intervals, (b,))
        if b-a >= 100 and (not i or intervals[i-1][1] <= a):
            by_length[b-a].append(a)
    return by_length


def discover(path, frames, capture):
    data = path.read_bytes()
    require(digest(data) == BASE, "base registry")
    base = json.loads(data)
    pins = base["evidence_sha256"]
    sizes = eligible(base, frames)
    pool = []
    for row in sorted(base["windows"], key=lambda r: r["evidence"]):
        if row.get("dependency") not in DEPS or row["end"]-row["start"] not in sizes:
            continue
        w = row
        while "prior_candidate" in w:
            prev = w["prior_candidate"]
            w = follow(prev, pins) if "pointer" in prev else prev
        ref = w.get("relocations")
        if (ref and len(ref["pointer"]) == 3 and ref["pointer"][::2] == ["records", "relocations"]
                and all(row[k] == w.get(k) for k in ("start", "end", "dependency", "target_body_sha256"))
                and "offset" in w["source"] and w["start"] in frames
                and frames[w["start"]]["end"] == w["end"]):
            pool.append(w)
    groups = defaultdict(list)
    for w in sorted(pool, key=lambda x: x["relocations"]["path"]):
        key = compiler(w, pins)
        if key:
            groups[key].append(w)
    hits = defaultdict(list)
    for (raw, shape), peers in groups.items():
        for a in sizes[len(raw)]:
            # Candidate discovery never uses the contents of the relocation fields.
            t = capture(a)
            if raw[:shape[0][0]] != t[:shape[0][0]]:
                continue
            if compare(raw, t, fields(shape))["relocation_qualified"]:
                hits[a].append(peers)
    chosen = defaultdict(list)
    sources, files = {}, {}
    for a, candidates in sorted(hits.items()):
        if len(candidates) != 1 or len({w["dependency"] for w in candidates[0]}) != 1:
            continue
        peer = min(candidates[0], key=lambda w: (abs(a-w["start"]), w["start"]))
        p = peer["start"]
        chosen[p].append(a)
        sources[p] = peer
        for key in ("source", "relocations"):
            name = peer[key]["path"]
            files[name] = pins[name]
    return dict(base=BASE, pins=files, templates=len(groups), hits=len(hits),
                groups=[[sources[p], chosen[p]] for p in sorted(chosen)])


def destination(body, a, field):
    offset, _, add = field
    return a + offset + struct.unpack_from("<i", body, offset)[0] - add


def plan(selection, frames, capture):
    require(selection["base"] == BASE, "selection identity")
    peers = {w["start"] for w, _ in selection["groups"]}
    starts = [a for _, targets in selection["groups"] for a in targets]
    both = sorted(peers.union(starts))
    require(len(both) == len(selection["groups"]) + len(starts)
            and all(frames[a]["end"] <= b for a, b in zip(both, both[1:])), "overlap")
    plans = {}
    for w, targets in sorted(selection["groups"], key=lambda pair: pair[0]["relocations"]["path"]):
        p = w["start"]
        require(w["target"] == "node115" and w["dependency"] in DEPS and frames[p]["end"] == w["end"],
                "witness metadata")
        raw, shape = compiler(w, selection["pins"])
        witness = capture(p)
        require(digest(witness) == w["target_body_sha256"]
                and compare(raw, witness, fields(shape))["relocation_qualified"], "witness mismatch")
        predictions = [destination(witness, p, f) for f in shape]
        for a in targets:
            require(frames[a]["end"] == a+len(raw), "target extent")
            plans[a] = w, raw, shape, predictions
    return plans


def image():
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(data) == NODE, "node digest")
    secs = {s["name"]: s for s in sections(data)}
    frames = {f["start"]: f for f in fde_extents(data)[1] if f["section"] == ".text"}

    def capture(a):
        return scan["read"](data, secs[".text"], a, frames[a]["end"]-a)

    return data, secs, frames, capture


def trial(a, raw, shape, predictions, target):
    mask = fields(shape)
    before = compare(raw, target, mask)
    require(before["relocation_qualified"], "unmasked difference")
    placed = bytearray(raw)
    attempt = bytearray(raw)
    failed, accepted, actual = [], [], []
    for field, pred in zip(shape, predictions, strict=True):
        i, kind, add = field
        struct.pack_into("<i", attempt, i, pred + add - (a+i))
        observed = destination(target, a, field)
        actual.append(observed)
        if observed != pred:
            failed.append(field)
            continue
        placed[i:i+4] = attempt[i:i+4]
        require(struct.pack("<i", pred+8+add-(a+i)) != target[i:i+4], "shifted operand")
        accepted.append(i)
    residual = fields(failed)
    after = compare(placed, target, residual)
    require(after["relocation_qualified"] and after["raw_equal"] == (not failed), "placement")
    if accepted:
        corrupt = placed.copy()
        corrupt[accepted[0]] ^= 1
        require(not compare(corrupt, target, residual)["relocation_qualified"], "placed bit")
    return placed, dict(before=before, after=after, trial_sha256=digest(attempt),
                        destinations=actual, relocations=residual, accepted=accepted)


def replay(selection, data, secs, frames, capture):
    plans = plan(selection, frames, capture)
    locations = scan["locations"](data, secs)
    rel = secs[".rela.dyn"]
    slots = {p for p, _, _ in struct.iter_unpack("<QQq", scan["read"](data, rel, rel["address"], rel["size"]))}
    code, records, excluded = bytearray(), [], []
    totals = defaultdict(Counter)
    for a, (w, raw, shape, preds) in sorted(plans.items()):
        target = capture(a)
        body, row = trial(a, raw, shape, preds, target)
        row.update(start=a, end=a+len(raw), fde=frames[a]["fde"], witness=w["start"],
                   target_body_sha256=digest(target), source_body_sha256=digest(body))
        reasons = set()
        if not row["accepted"]:
            reasons.add("no independent binding")
        for (_, k, _), v in zip(shape, row["destinations"], strict=True):
            if k == 9 and (v not in slots or not scan["read"](data, secs[".got"], v, 8)):
                reasons.add("unknown GOT")
            if k == 4 and v not in frames and not scan["read"](data, secs[".plt"], v, 1):
                reasons.add("unverified call boundary")
            if k == 2 and v in locations:
                path = locations[v][0]
                if not (path.startswith(("/rustc/", "/rust/deps/")) or "/z_vendor/" in path):
                    reasons.add("other Location")
        if reasons:
            excluded.append(dict(row, reasons=sorted(reasons)))
            continue
        row.update(source_offset=len(code), dependency=w["dependency"])
        if w["start"] == 0x150e1d0:
            row["id"] = f"node115-i3929-cdf-{a:x}"
        code.extend(body)
        records.append(row)
        totals[w["dependency"]].update(windows=1, extent=len(body), before=row["before"]["raw_equal_bytes"],
                                       after=row["after"]["raw_equal_bytes"], exact=int(not row["relocations"]),
                                       placed=len(row["accepted"]), remaining=len(row["relocations"]))
    return bytes(code), dict(target_sha256=NODE, totals=totals, records=records, excluded=excluded)


if __name__ == "__main__":
    args = sys.argv[1:]
    image_data = image()
    path = HERE / "selection.json"
    if args[:1] == ["--discover"]:
        path.write_bytes(encode(discover(Path(args[1]), *image_data[2:])))
    selection = json.loads(path.read_bytes())
    code, report = replay(selection, *image_data)
    for file, value in (("placed.bin", code), ("comparison.json", encode(report))):
        if args[:1] == ["--discover"] or args == ["--write"]:
            (HERE / file).write_bytes(value)
        require((HERE / file).read_bytes() == value, file)
        print(digest(value), file)
    print(NODE, len(selection["groups"]), "witnesses")
    print(len(report["records"]), "qualified", len(code), "bytes")
    print(json.dumps(report["totals"], sort_keys=True))
    print("excluded", Counter(reason for row in report["excluded"] for reason in row["reasons"]))
