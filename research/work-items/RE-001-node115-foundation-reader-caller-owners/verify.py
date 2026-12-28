"""Give generic MessagePack/JSON reader windows registered under foundation the owner of the type they decode.

The windows come from the RE-002 elf-*-readers packets. Their labels are generic ("MessagePack struct reader (0x...)"),
and their code holds no serde derive string of its own, so RE-001-node115-foundation-type-reader-owners kept them.
Here the type is taken from two independent sources and a window moves only when both agree:

1. the compiled model the packet matched the window against (records.json: models[record.model].role), which names
   exactly one first-party type, and
2. the #115 call graph: the nearest functions (callers or callees, up to DEPTH steps) whose own code names serde
   derive strings "<kind> T with N elements" all name that same single type. When callers and callees together are
   ambiguous, the nearest callers alone, then the nearest callees alone, may name it instead.

The owner comes from RE-001-node115-function-owners/type-owners.tsv, basis "reviewed" or "file" only.
Reads the #115 ELF as data (never runs it). Without --apply it writes review.tsv and summary.json only.
"""
import csv, collections, json, re, runpy, struct, sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / "research/work-items/RE-001-node115-fde-component-ownership"))
import ownership as o  # noqa: E402

READERS = ["RE-002-node115-elf-rmp-message-readers", "RE-002-node115-elf-rmp-struct-readers",
           "RE-002-node115-elf-rmp-action-readers", "RE-002-node115-elf-json-struct-readers"]
KIND = r"(?:tuple struct|unit struct|newtype struct|struct variant|tuple variant|newtype variant|unit variant|struct|enum)"
COUNTED = re.compile(KIND + r" ([A-Z]\w*)(?:::\w+)? with \d+ elements?")
ROLE_TYPE = re.compile(r"(?:at_[0-9a-f]+::)?([A-Z]\w*)(?:<[^>]*>)? as Deserialize>")
GENERIC = re.compile(r"^(MessagePack|JSON) [a-z ]*reader( family)? \((0x[0-9a-f]+)\)$")
DONE = re.compile(r"^(MessagePack|JSON) (?:reader|field visitor) of \w+ ()\((0x[0-9a-f]+)\)$")
WRONG_TYPE_OWNER = {"Mempool", "ErrDurGuard"}
DEPTH = 3
# RE-008-i3928-staking-type-owner-chains-115 later moved two PendingWithdrawals readers this review kept, 0x1b9b820
# and 0x4936050, from foundation to staking on caller chains the type table does not have.
LATER = runpy.run_path(str(ROOT / "research/work-items/RE-008-i3928-staking-type-owner-chains-115/move.py"))["MOVES"]

sys.path.insert(0, str(ROOT / "research/work-items/RE-001-node115-four-list-owner-moves"))
from owner_moves import before, types_before  # noqa: E402  the owners and types of the day of this review
l1_shared_before = runpy.run_path(str(ROOT / "research/work-items/RE-001-node115-l1-shared-binary-inventory/l1_shared_moves.py"))["before"]  # owners before the moves of that packet
vaults_before = runpy.run_path(str(ROOT / "research/work-items/RE-001-node115-vaults-binary-inventory/vaults_moves.py"))["before"]  # owners before the moves of that packet


def as_reviewed(w):
    """The registry row as this review saw it: undoes only that packet's two moves, matched by owner and label."""
    shard, label = LATER.get(w["start"], (None, None))
    if label and w["component"] == "staking" and w["label"] == label and not w.get("dependency"):
        return {**w, "component": "foundation", "label": "MessagePack action reader family (%#x)" % w["start"]}
    return w


def main():
    apply = "--apply" in sys.argv
    dest = Path(sys.argv[sys.argv.index("--out") + 1]) if "--out" in sys.argv else PACKET
    image, fdes, rows = o.graph(6)
    starts = [s for s, _ in fdes]
    import bisect

    def containing(va):
        i = bisect.bisect_right(starts, va) - 1
        return starts[i] if i >= 0 and va < fdes[i][1] else None

    def strings(refs):
        out = set()
        for r in refs:
            t = image.relative.get(r)
            if t is None or not image.within(t, ".rodata"):
                continue
            n, = struct.unpack_from("<Q", image.data, image.offset(r) + 8)
            if 0 < n < 200:
                a = image.offset(t)
                m = COUNTED.fullmatch(image.data[a:a + n].decode("utf-8", "replace"))
                if m:
                    out.add(m[1])
        return out

    names, down, up = {}, {}, collections.defaultdict(set)
    for start, branches, taken, data_refs, _ in rows:
        names[start] = strings(data_refs)
        callees = {containing(t) for t in branches} - {None, start}
        down[start] = callees
        for c in callees:
            up[c].add(start)

    def nearest(start, way=("up", "down")):
        seen, frontier = {start}, {start}
        for depth in range(1, DEPTH + 1):
            nxt = set()
            for f in frontier:
                if "up" in way:
                    nxt.update(up.get(f, set()) - seen)
                if "down" in way:
                    nxt.update(down.get(f, set()) - seen)
            seen |= nxt
            found = [names[f] for f in nxt if names.get(f)]
            if found:
                return depth, set().union(*found), sum(len(x) == 1 for x in found), len(found)
            frontier = nxt
        return None, set(), 0, 0

    roles = {}
    for pk in READERS:
        d = json.loads((ROOT / "research/work-items" / pk / "records.json").read_text(encoding="utf-8"))
        for r in d["records"]:
            roles[r["start"]] = (pk, d["models"][r["model"]]["role"])
    owners = {}
    with (ROOT / "research/work-items/RE-001-node115-function-owners/type-owners.tsv").open() as fh:
        for v in types_before(csv.reader(fh, delimiter="\t"))[1:]:
            owners[v[0]] = (v[1], v[2])
    reg = json.loads((ROOT / "research/byte-windows.json").read_text(encoding="utf-8"))
    shards = {p: json.loads((ROOT / p).read_text(encoding="utf-8")) for p in reg["shards"]}
    out, moves = [], []
    for p, d in shards.items():
        for i, w in enumerate(before(vaults_before(l1_shared_before(d.get("windows", []))))):
            if w.get("target") != "node115" or w.get("dependency"):
                continue
            w = as_reviewed(w)
            g = DONE.match(w["label"]) if w.get("component") != "foundation" else GENERIC.match(w["label"]) or DONE.match(w["label"])
            if not g or w["start"] not in roles:
                continue
            pk, role = roles[w["start"]]
            rt = set(ROLE_TYPE.findall(role))
            own = names.get(w["start"], set())
            depth, near, single, total = nearest(w["start"])
            row = {"start_va": hex(w["start"]), "bytes": w["end"] - w["start"], "window_id": w["id"], "packet": pk,
                   "model_role": role, "own_types": ",".join(sorted(own)), "depth": depth or "",
                   "graph_types": ",".join(sorted(near)), "owner": ""}
            if role.startswith("drop_in_place"):
                verdict = "kept: drop glue (owner by drop rule, not by reader)"
            elif len(rt) != 1:
                verdict = "kept: model role names %d types" % len(rt)
            else:
                t = next(iter(rt))
                evid = own if own else near
                if evid != {t} and not own:
                    for way in (("up",), ("down",)):
                        d1, n1, _, _ = nearest(w["start"], way)
                        if n1 == {t}:
                            evid = n1
                            row["depth"] = "%s %s" % (way[0], d1)
                            row["graph_types"] = t
                            break
                ow, basis = owners.get(t, ("", ""))
                row["owner"] = ow
                if t in WRONG_TYPE_OWNER:
                    verdict = "kept: type table rejected in review"
                elif evid != {t}:
                    verdict = "kept: graph names %s" % (",".join(sorted(evid)) or "nothing")
                elif not ow.startswith("component:") or basis not in ("reviewed", "file"):
                    verdict = "kept: no reviewed owner for %s (%s %s)" % (t, ow, basis)
                else:
                    verdict = "owner verified"
                    moves.append((p, i, t, ow.split(":", 1)[1], g))
            row["verdict"] = verdict
            out.append(row)
    cols = ["start_va", "bytes", "window_id", "packet", "model_role", "own_types", "depth", "graph_types", "owner", "verdict"]
    with (dest / "review.tsv").open("w", newline="") as fh:
        wr = csv.DictWriter(fh, cols, delimiter="\t", lineterminator="\n")
        wr.writeheader()
        for r in sorted(out, key=lambda r: int(r["start_va"], 16)):
            wr.writerow(r)
    tally = collections.Counter("kept: call graph names other or no types" if r["verdict"].startswith("kept: graph") else r["verdict"] for r in out)
    per = collections.defaultdict(lambda: [0, 0])
    for p, i, t, ow, g in moves:
        w = shards[p]["windows"][i]
        per[ow][0] += 1
        per[ow][1] += w["end"] - w["start"]
    summary = {"target_sha256": o.SHA, "generic_windows": len(out), "generic_bytes": sum(r["bytes"] for r in out),
               "verdicts": dict(sorted(tally.items())), "moved_windows": len(moves),
               "moved_bytes": sum(v[1] for v in per.values()),
               "per_owner": {k: {"windows": v[0], "bytes": v[1]} for k, v in sorted(per.items())}}
    (dest / "summary.json").write_text(json.dumps(summary, indent=1) + "\n", encoding="utf-8")
    print(json.dumps(summary))
    if apply:
        touched = set()
        for p, i, t, ow, g in moves:
            w = shards[p]["windows"][i]
            kind = g[1] + " " + ("field visitor" if "FieldVisitor" in roles[w["start"]][1] else "reader")
            w["component"] = ow
            w["label"] = "%s of %s (%s)" % (kind, t, g[3])
            touched.add(p)
        for p in sorted(touched):
            (ROOT / p).write_text(json.dumps(shards[p], separators=(",", ":")) + "\n", encoding="utf-8")
        print("applied", len(moves), "windows in", len(touched), "shards")


if __name__ == "__main__":
    main()
