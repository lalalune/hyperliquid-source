"""Give each registered window of RE-002-node115-elf-json-small-map its compiled role in the label.

The 423 windows node115-fp-elf-json-small-map-* all carried the family title "JSON reader of the 64-entry pair map",
also for drop glue and Visitor::expecting. The packet records.json names the compiled role of every matched FDE.
The new label follows the convention of the wave 2-4 packets: "<family title> (<role>, <start>)".

  python3 verify.py           write review.tsv and summary.json (to --out DIR if given), change nothing
  python3 verify.py --apply   also rewrite the labels in research/byte-windows/fp-foundation.json and the
                              same-destination duplicate labels that quote the old text (idempotent)
"""
import csv, json, sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
SRC = ROOT / "research/work-items/RE-002-node115-elf-json-small-map/records.json"
SHARD = ROOT / "research/byte-windows/fp-foundation.json"
DUPS = ROOT / "research/byte-windows/foundation-same-destination-duplicates.json"
TITLE = "JSON reader of the 64-entry pair map"
PREFIX = "node115-fp-elf-json-small-map-"


def label(role, start):
    return "%s (%s, %s)" % (TITLE, role, hex(start))


def main():
    out = Path(sys.argv[sys.argv.index("--out") + 1]) if "--out" in sys.argv else PACKET
    rec = {r["start"]: r for r in json.loads(SRC.read_text(encoding="utf-8"))["records"]}
    shard = json.loads(SHARD.read_text(encoding="utf-8"))
    rows, new = [], {}
    for w in shard["windows"]:
        if not w["id"].startswith(PREFIX):
            continue
        r = rec[w["start"]]
        assert (r["start"], r["end"]) == (w["start"], w["end"]), w["id"]
        lab = label(r["role"], w["start"])
        rows.append({"window_id": w["id"], "start": hex(w["start"]), "size": w["end"] - w["start"],
                     "role": r["role"], "model": r["model"], "label": lab})
        new[w["id"]] = lab
    dup_rows = []
    dups = json.loads(DUPS.read_text(encoding="utf-8"))
    for w in dups["windows"]:
        for wid, lab in new.items():
            for old in ("same-destination duplicate of %s: %s (" % (wid, TITLE), "same-destination duplicate of %s: %s" % (wid, lab)):
                if w["label"].startswith(old):
                    dup_rows.append((w, "same-destination duplicate of %s: %s" % (wid, lab)))
                    break
    if "--apply" in sys.argv:
        for w in shard["windows"]:
            if w["id"] in new:
                w["label"] = new[w["id"]]
        SHARD.write_text(json.dumps(shard, separators=(",", ":")) + "\n", encoding="utf-8")
        for w, lab in dup_rows:
            w["label"] = lab
        DUPS.write_text(json.dumps(dups, separators=(",", ":")) + "\n", encoding="utf-8")
    cols = ["window_id", "start", "size", "role", "model", "label"]
    with (out / "review.tsv").open("w", newline="") as fh:
        wr = csv.DictWriter(fh, cols, delimiter="\t", lineterminator="\n")
        wr.writeheader()
        wr.writerows(rows)
    roles = {}
    for r in rows:
        k = r["role"]
        roles.setdefault(k, [0, 0])
        roles[k][0] += 1
        roles[k][1] += r["size"]
    summary = {"windows": len(rows), "bytes": sum(r["size"] for r in rows),
               "by_role": dict(sorted(roles.items(), key=lambda kv: -kv[1][0])),
               "duplicate_labels": sorted(w["id"] for w, _ in dup_rows)}
    (out / "summary.json").write_text(json.dumps(summary, indent=1) + "\n", encoding="utf-8")
    print(json.dumps(summary))


if __name__ == "__main__":
    main()
