"""Find first-party foundation windows whose code names exactly one serde type owned elsewhere, and move the reviewed ones.

Reads the #115 ELF as data (never runs it). The derive-string reader is the one of
RE-001-node115-foundation-type-reader-owners/verify.py: each RIP-relative lea into .data.rel.ro that points at a
(&str) pair whose text is "<kind> T with N elements" names T.

--seed     rebuild candidates.tsv from the registry (first-party foundation windows naming one non-foundation type).
(default)  recheck every candidate and write review.tsv and summary.json (to --out DIR if given).
--apply    also move candidates whose type owner has basis reviewed or file to that owner (component only).
"""
import csv, importlib.util, json, struct, sys
from pathlib import Path
import capstone

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
_spec = importlib.util.spec_from_file_location(
    "tro", ROOT / "research/work-items/RE-001-node115-foundation-type-reader-owners/verify.py")
tro = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(tro)
# RE-012-node115-transport-owner-corrections later moved the GossipPriorityGasAuctionChange readers to action-wire on
# caller evidence the type table does not have. restore() gives the registry view this review was made for.
_spec = importlib.util.spec_from_file_location(
    "corrections", ROOT / "research/work-items/RE-012-node115-transport-owner-corrections/corrections.py")
corrections = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(corrections)
ACCEPT = ("reviewed", "file")


EXPECTED_OFFLINE_LOG_EXACT = ['$ git rev-parse HEAD', '553633f89845dfe661ed13c86ff4e0496cc4e64b', '$ python3 verify.py --seed   (registry as on main)', '{"target_sha256": "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301", "candidates": 67, "verdicts": {"kept: type owner basis ambiguous": {"windows": 14, "bytes": 41794}, "kept: type owner basis layer": {"windows": 12, "bytes": 32034}, "kept: type owner basis pattern": {"windows": 5, "bytes": 19784}, "kept: type owner basis split": {"windows": 33, "bytes": 123558}, "move or at its owner": {"windows": 3, "bytes": 813}}}', '$ cut -f4 candidates.tsv | sort | uniq -c', '      2 DelayedActionId', '      6 DeployerState', '      8 ErrDurGuard', '      2 GasAuction', '      3 GossipPriorityGasAuctionChange', '      2 Hardfork', '      2 HashHardQuorum', '      3 Mempool', '      4 MidToSpotOracleEmaTracker', '      2 PendingWithdrawals', '      5 Point', '      4 Range', '      3 ReserveLegState', '      2 RetiredSigner', '      5 SetUsdcRouting', '      2 TwapHeapKey', '      5 UserState', '      1 ValidatorL1StreamTracker', '      6 ValidatorL1VoteAction', '$ python3 verify.py --apply', '{"target_sha256": "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301", "candidates": 67, "verdicts": {"kept: type owner basis ambiguous": {"windows": 14, "bytes": 41794}, "kept: type owner basis layer": {"windows": 12, "bytes": 32034}, "kept: type owner basis pattern": {"windows": 5, "bytes": 19784}, "kept: type owner basis split": {"windows": 33, "bytes": 123558}, "move or at its owner": {"windows": 3, "bytes": 813}}}', 'rewrote 1 shards; moved 3', '$ python3 verify.py   (after the move)', '{"target_sha256": "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301", "candidates": 67, "verdicts": {"kept: type owner basis ambiguous": {"windows": 14, "bytes": 41794}, "kept: type owner basis layer": {"windows": 12, "bytes": 32034}, "kept: type owner basis pattern": {"windows": 5, "bytes": 19784}, "kept: type owner basis split": {"windows": 33, "bytes": 123558}, "move or at its owner": {"windows": 3, "bytes": 813}}}', '$ cut -f6 review.tsv | sort | uniq -c', '      3 at its owner', '     14 kept: type owner basis ambiguous', '     12 kept: type owner basis layer', '      5 kept: type owner basis pattern', '     33 kept: type owner basis split']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    out = Path(sys.argv[sys.argv.index("--out") + 1]) if "--out" in sys.argv else PACKET
    blob = tro.ELF.read_bytes()
    assert __import__("hashlib").sha256(blob).hexdigest() == tro.SHA
    sec = tro.sections(blob)
    rel = tro.relative(blob, sec)

    def read(va, n):
        for a, off, s in sec.values():
            if a <= va and va + n <= a + s:
                return blob[off + va - a: off + va - a + n]
        return None

    ro = sec[".data.rel.ro"]
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True

    def types_named(w):
        named = set()
        for ins in md.disasm(read(w["start"], w["end"] - w["start"]), w["start"]):
            if ins.mnemonic != "lea":
                continue
            op = ins.operands[1]
            if op.mem.base != capstone.x86.X86_REG_RIP:
                continue
            to = ins.address + ins.size + op.mem.disp
            if not (ro[0] <= to and to + 16 <= ro[0] + ro[2]):
                continue
            n = struct.unpack("<Q", read(to + 8, 8))[0]
            ptr = rel.get(to)
            if ptr is None or not 0 < n < 200:
                continue
            raw = read(ptr, n)
            if raw:
                m = tro.COUNTED.fullmatch(raw.decode("utf-8", "replace"))
                if m:
                    named.add(m[1])
        return named

    sys.path.insert(0, str(ROOT / "research/work-items/RE-001-node115-four-list-owner-moves"))
    from owner_moves import before, types_before  # the owners and types of the day of this review
    table = types_before(csv.reader((tro.OWNERS / "type-owners.tsv").open(), delimiter="\t"))
    owners = {v[0]: dict(zip(table[0], v)) for v in table[1:]}
    reg = json.loads((ROOT / "research/byte-windows.json").read_text())
    shards = {p: json.loads((ROOT / p).read_text()) for p in reg["shards"]}
    where = {}
    for p, d in shards.items():
        for i, w in enumerate(d.get("windows", [])):
            if w.get("target") == "node115":
                where[w["id"]] = (p, i)
    cand = PACKET / "candidates.tsv"
    if "--seed" in sys.argv:
        rows = []
        for p, d in shards.items():
            for w in d.get("windows", []):
                if w.get("target") != "node115" or w["component"] != "foundation" or w.get("dependency"):
                    continue
                named = types_named(w)
                if len(named) == 1:
                    t = next(iter(named))
                    if t in owners and owners[t]["owner"] != "component:foundation":
                        rows.append("%s\t%s\t%d\t%s\n" % (w["id"], hex(w["start"]), w["end"] - w["start"], t))
        cand.write_text("window_id\tstart_va\tsize\ttype\n" + "".join(sorted(rows, key=lambda r: int(r.split("\t")[1], 16))))
    rows, todo = [], []
    for c in csv.DictReader(cand.open(), delimiter="\t"):
        loc = where.get(c["window_id"])
        row = {"window_id": c["window_id"], "start_va": c["start_va"], "type": c["type"]}
        if not loc:
            rows.append({**row, "verdict": "not in registry"}); continue
        w, = corrections.restore(before([shards[loc[0]]["windows"][loc[1]]]))
        t = owners.get(c["type"], {})
        row["owner"], row["basis"] = t.get("owner", ""), t.get("basis", "")
        row["registered"] = w["component"] + ("/" + w["dependency"] if w.get("dependency") else "")
        target = row["owner"].split(":", 1)[-1]
        if hex(w["start"]) != c["start_va"] or w["end"] - w["start"] != int(c["size"]):
            row["verdict"] = "extent changed"
        elif types_named(w) != {c["type"]}:
            row["verdict"] = "code no longer names one type"
        elif row["basis"] not in ACCEPT:
            row["verdict"] = "kept: type owner basis %s" % (row["basis"] or "none")
        elif c["type"] in tro.WRONG_TYPE_OWNER:
            row["verdict"] = "kept: type table rejected in review"
        elif w["component"] == target:
            row["verdict"] = "at its owner"
        elif w["component"] == "foundation" and not w.get("dependency"):
            row["verdict"] = "move"
            todo.append((loc, w, target))
        else:
            row["verdict"] = "registered elsewhere"
        rows.append(row)
    cols = ["window_id", "start_va", "type", "owner", "basis", "verdict"]
    with (out / "review.tsv").open("w", newline="") as fh:
        wr = csv.DictWriter(fh, cols, delimiter="\t", lineterminator="\n")
        wr.writeheader()
        for r in rows:
            wr.writerow({k: r.get(k, "") for k in cols})
    tally, size = {}, {}
    for r in rows:
        v = "move or at its owner" if r["verdict"] in ("move", "at its owner") else r["verdict"]
        tally[v] = tally.get(v, 0) + 1
    by = {r["window_id"]: r for r in rows}
    for c in csv.DictReader(cand.open(), delimiter="\t"):
        v = by[c["window_id"]]["verdict"]
        v = "move or at its owner" if v in ("move", "at its owner") else v
        size[v] = size.get(v, 0) + int(c["size"])
    summary = {"target_sha256": tro.SHA, "candidates": len(rows),
               "verdicts": {k: {"windows": tally[k], "bytes": size[k]} for k in sorted(tally)}}
    (out / "summary.json").write_text(json.dumps(summary, indent=1) + "\n")
    print(json.dumps(summary))
    if "--apply" in sys.argv:
        touched = set()
        moved = []
        for (p, i), w, target in todo:
            w["component"] = target
            touched.add(p)
            moved.append("%s\t%s\t%s\n" % (w["id"], hex(w["start"]), target))
        for p in sorted(touched):
            (ROOT / p).write_text(json.dumps(shards[p], separators=(",", ":")) + "\n")
        if moved:
            (PACKET / "moved.tsv").write_text("window_id\tstart_va\tcomponent\n" + "".join(moved))
        print("rewrote", len(touched), "shards; moved", len(moved))


if __name__ == "__main__":
    main()
