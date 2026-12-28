"""Drop glue among the action-wire A windows gets the dependency tag rust-core (issue 3912).

RE-001 function owners files drop glue under sysroot:core ("Conventions") and node-runtime applied it the same way
(component kept, dependency rust-core). A window qualifies when it is an A row of inventory.tsv and owners.tsv.gz
proves it sysroot:core by rule drop-slot (first slot of a vtable) or copy (same code and destinations as a drop slot
or a rust-core drop window). For each copy the twin is re-read from the image: the normalized instructions (jump
targets inside the body as offsets, rip-relative operands masked) must be equal and every outside call or jump
destination must be the same address or two registered windows with the same label.

--write stores drop-glue-moves.tsv; --apply also sets dependency rust-core in the registry shards and appends the
moves to RE-001 moved-windows.tsv. Without flags it prints the table and the twin checks (inventory.tsv must be the
one from before the move). --self-test rechecks the stored table against the image and the registry.
"""
import csv, gzip, json, sys
from pathlib import Path

import capstone

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
OWNERS = ROOT / "research/work-items/RE-001-node115-function-owners"
sys.path.insert(0, str(PACKET))
from inventory import registry  # noqa: E402
sys.path.insert(0, str(OWNERS))
import decode  # noqa: E402

COLUMNS = ["start", "window_id", "size", "rule", "twin", "twin_check", "label"]


def rows():
    own = {}
    with gzip.open(OWNERS / "owners.tsv.gz", "rt") as handle:
        for r in csv.DictReader(handle, delimiter="\t"):
            own[int(r["start_va"], 16)] = r
    reg = registry()
    out = []
    for r in csv.DictReader(open(PACKET / "inventory.tsv"), delimiter="\t"):
        va = int(r["start_va"], 16)
        o = own.get(va, {})
        if r["set"] == "A" and o.get("class") == "proved" and o.get("owner") == "sysroot:core" \
                and o.get("rule") in ("copy", "drop-slot"):
            twin = o["evidence"].split()[-1] if o["rule"] == "copy" else ""
            out.append({"start": r["start_va"], "window_id": reg[va]["id"], "size": r["size"], "rule": o["rule"],
                        "twin": twin, "twin_check": "", "label": reg[va]["label"][:120]})
    return out, reg


def check_twins(table, reg):
    image = decode.Image()
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    starts = sorted(reg)
    import bisect

    def label_at(t):
        i = bisect.bisect_right(starts, t) - 1
        w = reg[starts[i]] if i >= 0 else None
        return w["label"] if w and w["start"] <= t < w["end"] else None

    def norm(s, n):
        ins, dst = [], []
        for i in md.disasm(image.read(".text", s, n), s):
            op = i.op_str
            if i.mnemonic.startswith("j") or i.mnemonic == "call":
                try:
                    t = int(op, 16)
                    if s <= t < s + n:
                        op = "L%x" % (t - s)
                    else:
                        dst.append(t)
                        op = "EXT"
                except ValueError:
                    pass
            if "[rip" in op:
                op = op.split("[rip")[0] + "[rip]" + op.split("]", 1)[1]
            ins.append((i.mnemonic, op))
        return ins, dst

    for r in table:
        if r["rule"] != "copy":
            r["twin_check"] = "drop-slot"
            continue
        n = int(r["size"])
        a, b = int(r["start"], 16), int(r["twin"], 16)
        x, dx = norm(a, n)
        y, dy = norm(b, n)
        same = len(dx) == len(dy) and all(p == q or (label_at(p) and label_at(p) == label_at(q)) for p, q in zip(dx, dy))
        r["twin_check"] = "code-equal;destinations-equal" if x == y and same else "FAILED"


def apply(table):
    ids = {r["window_id"] for r in table}
    for path in sorted((ROOT / "research/byte-windows").glob("*.json")):
        text = path.read_text(encoding="utf-8")
        doc = json.loads(text)
        hit = False
        for w in doc["windows"]:
            if w.get("id") in ids and w["component"] == "action-wire" and not w.get("dependency"):
                w["dependency"] = "rust-core"
                hit = True
        if hit:
            indent = 1 if text.startswith("{\n ") else None
            path.write_text(json.dumps(doc, indent=indent, separators=(",", ":") if indent is None else None)
                            + ("\n" if text.endswith("\n") else ""), encoding="utf-8")
    with (OWNERS / "moved-windows.tsv").open("a", newline="") as handle:
        out = csv.writer(handle, delimiter="\t", lineterminator="\n")
        for r in table:
            out.writerow([r["start"], r["window_id"], "action-wire", "", "action-wire", "rust-core", ""])


def self_test():
    """Recheck the stored table: every twin check again, and the registry carries the tag on every window."""
    table = list(csv.DictReader(open(PACKET / "drop-glue-moves.tsv"), delimiter="	"))
    reg = registry()
    stored = [r["twin_check"] for r in table]
    check_twins(table, reg)
    by_id = {w["id"]: w for w in reg.values()}
    tagged = sum(by_id[r["window_id"]]["component"] == "action-wire" and by_id[r["window_id"]].get("dependency") == "rust-core"
                 for r in table)
    same = stored == [r["twin_check"] for r in table]
    print("self-test windows", len(table), "twin checks reproduced", same, "tagged rust-core", tagged)
    return 0 if same and tagged == len(table) and "FAILED" not in stored else 1


def main():
    if "--self-test" in sys.argv:
        return self_test()
    table, reg = rows()
    check_twins(table, reg)
    for r in table:
        print("\t".join(str(r[c]) for c in COLUMNS))
    print("windows", len(table), "bytes", sum(int(r["size"]) for r in table),
          "failed", sum(r["twin_check"] == "FAILED" for r in table))
    if any(r["twin_check"] == "FAILED" for r in table):
        return 1
    if "--write" in sys.argv or "--apply" in sys.argv:
        with open(PACKET / "drop-glue-moves.tsv", "w", newline="") as handle:
            out = csv.DictWriter(handle, COLUMNS, delimiter="\t", lineterminator="\n")
            out.writeheader()
            out.writerows(table)
    if "--apply" in sys.argv:
        apply(table)
    return 0


if __name__ == "__main__":
    sys.exit(main())
