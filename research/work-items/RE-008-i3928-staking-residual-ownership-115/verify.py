"""Owner evidence for the 152 node #115 functions allocated to staking by address proximity.

Every assignment names tokens or call edges. This script derives them again from the ELF and fails when a
function has none. Functions without such evidence stay "open".
"""
import argparse, collections, hashlib, json, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE))
from image115 import Image  # noqa: E402

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def registered_staking():
    reg = json.loads((ROOT / "research/byte-windows.json").read_text(encoding="utf-8"))
    rows = list(reg["windows"])
    for shard in reg["shards"]:
        rows += json.loads((ROOT / shard).read_text(encoding="utf-8"))["windows"]
    return set(w["start"] for w in rows if w["target"] == "node115" and w["component"] == "staking")


def check(img, calls, va, kind, args):
    if kind == "own":
        return args[0] in img.tokens(va)
    if kind == "caller":
        return int(args[0], 16) in calls[va] and (len(args) == 1 or args[1] in img.tokens(int(args[0], 16)))
    if kind == "sibling":
        c, s = int(args[0], 16), int(args[1], 16)
        return c in calls[va] and c in calls[s] and args[2] in img.tokens(s)
    return False


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args(argv)
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    if hashlib.sha256(data).hexdigest() != SHA:
        raise SystemExit("target digest differs")
    img = Image(data)
    rows, wanted = dict(), set()
    for g in json.loads((HERE / "owners.json").read_text(encoding="utf-8"))["groups"]:
        for a in g["functions"]:
            va = int(a, 16)
            if va in rows or va not in img.fde:
                raise SystemExit("bad function " + a)
            rows[va] = g
            wanted.add(va)
        for e in g["evidence"]:
            wanted.update(int(x, 16) for x in e[1:3] if x.startswith("0x"))
    calls = img.callers(wanted)
    trusted = registered_staking() | set(v for v, g in rows.items() if g["owner"] == "staking" and g["status"] != "open")
    for g in rows.values():
        for e in g["evidence"]:
            if e[0] == "caller" and len(e) == 2 and int(e[1], 16) not in trusted:
                raise SystemExit("caller without its own evidence " + e[1])
    lines, failed = ["start\tbytes\towner\tstatus\tcallers\tevidence"], []
    total, size = collections.Counter(), collections.Counter()
    for va, g in sorted(rows.items()):
        ok = [e for e in g["evidence"] if check(img, calls, va, e[0], e[1:])]
        if not ok and g["status"] != "open":
            failed.append("%#x" % va)
        total[g["owner"], g["status"]] += 1
        size[g["owner"], g["status"]] += img.fde[va]
        lines.append("%#x\t%d\t%s\t%s\t%d\t%s" % (va, img.fde[va], g["owner"], g["status"], len(calls[va]),
                                                 "; ".join(" ".join(e) for e in ok) or g["note"]))
    if failed:
        raise SystemExit("no evidence for " + " ".join(failed))
    text = "\n".join(lines) + "\n"
    if args.write:
        (HERE / "ownership.tsv").write_text(text, encoding="utf-8")
    elif (HERE / "ownership.tsv").read_text(encoding="utf-8") != text:
        raise SystemExit("ownership.tsv does not reproduce")
    for k in sorted(total):
        print("%-16s %-12s %4d functions %7d B" % (k[0], k[1], total[k], size[k]))
    print("total %d functions %d B" % (len(rows), sum(img.fde[v] for v in rows)))
    if check(img, calls, 0x36c8a10, "own", ["text:VALIDATOR_LEAVE"]) or check(img, calls, 0x36c8a10, "caller", ["0x422abf0"]):
        raise SystemExit("negative control accepted")
    print("negative controls rejected: absent token, absent call edge")
    return rows


if __name__ == "__main__":
    sys.exit(0 if main() else 1)
