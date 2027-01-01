"""RE-002: unwind-record status of the registered rust-alloc windows of node 115.

Joins the alloc windows (pinned in unwind-projection.tsv; --refresh rebuilds it from the live registry) with the bulk
unwind comparison RE-002-node115-unwind-comparison (results.tsv: equal / padding / call-site-ranges per rebuilt start;
open.tsv: registered windows that survey did not rebuild, with the reason). A window with neither is classified by
whether its extent is one complete FDE of the node. Writes unwind-summary.json and unwind-open.tsv; without --refresh
it recomputes both and fails if they differ from the committed files. If the survey files no longer have the digests
recorded in unwind-summary.json (the survey was rerun), the check reports STALE and passes: rerun with --refresh.
"""
import argparse
import collections
import csv
import io
import hashlib
import json
import sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
sys.path.insert(0, str(PACKET))
import closure
from fde_extents import eh_frame_records

SURVEY = closure.ROOT / "research/work-items/RE-002-node115-unwind-comparison"


def tsv(path):
    return list(csv.DictReader(io.StringIO(path.read_text()), delimiter="\t"))


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--refresh", action="store_true")
    args = ap.parse_args()
    if args.refresh:
        seen, lines = set(), ["start\tend\tid"]
        for s, e, _owner, is_dep, wid in closure.registry():
            if is_dep and s not in seen:
                seen.add(s)
                lines.append("%s\t%s\t%s" % (hex(s), hex(e), wid))
        (PACKET / "unwind-projection.tsv").write_text("\n".join(lines) + "\n")
    digests = dict((n, hashlib.sha256((SURVEY / n).read_bytes()).hexdigest()) for n in ("results.tsv", "open.tsv"))
    if not args.refresh:
        old = json.loads((PACKET / "unwind-summary.json").read_text()).get("survey_sha256")
        if old != digests:
            print("unwind.py: STALE (survey files changed; rerun with --refresh)")
            return
    wins = [(int(r["start"], 16), int(r["end"], 16), r["id"]) for r in tsv(PACKET / "unwind-projection.tsv")]
    res = dict((int(r["start"], 16), r["result"]) for r in tsv(SURVEY / "results.tsv"))
    opn = {}
    for r in tsv(SURVEY / "open.tsv"):
        for a in r["starts"].split():
            opn[int(a, 16)] = ("open:" + r["reason"], r["packet"])
    fde = dict((f["start"], f["end"]) for f in eh_frame_records(closure.TARGET.read_bytes())[1])
    count, size, rows = collections.Counter(), collections.Counter(), []
    for s, e, wid in wins:
        pk = ""
        if s in res:
            k = res[s]
        elif s in opn:
            k, pk = opn[s]
        elif fde.get(s) == e:
            k = "not-in-survey-one-fde"
        elif s in fde:
            k = "not-in-survey-fde-start-other-end"
        else:
            k = "not-in-survey-no-fde-start"
        count[k] += 1
        size[k] += e - s
        if k != "equal":
            rows.append("%s\t%s\t%d\t%s\t%s\t%s" % (hex(s), hex(e), e - s, k, wid, pk))
    summary = dict(target_sha256=closure.TARGET_SHA, survey_sha256=digests, windows=len(wins), bytes=sum(e - s for s, e, _ in wins),
                   by_status=dict((k, dict(windows=count[k], bytes=size[k])) for k in sorted(count)))
    out_s = json.dumps(summary, indent=1, sort_keys=True) + "\n"
    out_o = "start\tend\tbytes\tstatus\tid\tsurvey_packet\n" + "".join(r + "\n" for r in rows)
    if args.refresh:
        (PACKET / "unwind-summary.json").write_text(out_s)
        (PACKET / "unwind-open.tsv").write_text(out_o)
        print(json.dumps(summary, sort_keys=True))
    else:
        ok = (PACKET / "unwind-summary.json").read_text() == out_s and (PACKET / "unwind-open.tsv").read_text() == out_o
        print("unwind.py: " + ("OK" if ok else "MISMATCH"))
        sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
