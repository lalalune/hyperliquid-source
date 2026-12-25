"""Check the evidence for each corrected owner against the node 115 ELF and the live registry.

Usage, from the repository root: verify.py [--apply]. --apply rewrites the component of each listed window in place
in its registry shard (ids, extents, labels, sources and dependency tags unchanged) and then verifies.
"""
import csv
import hashlib
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path[:0] = [str(ROOT / "tools"), str(HERE.parent / "RE-008-i3928-staking-residual-ownership-115")]
import byte_progress  # noqa: E402
from capstone.x86 import X86_OP_MEM, X86_REG_RIP  # noqa: E402
from image115 import Image  # noqa: E402

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def calls(img, user, va):
    for i in img.md.disasm(img.read(user, img.fde[user]), user):
        if i.mnemonic in ("call", "jmp") and i.operands and i.operands[0].type == 2 and i.operands[0].imm == va:
            return True
    return False


def chain(img, va, links):
    """Each link is the only direct caller of the one below it."""
    for user in links:
        if set(img.callers({va}).get(va, ())) != {user} or not calls(img, user, va):
            return False
        va = user
    return True


def refers(img, user, va):
    for i in img.md.disasm(img.read(user, img.fde[user]), user):
        for op in i.operands:
            if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP and i.address + i.size + op.mem.disp == va:
                return True
    return False


def apply(rows, folder="research/byte-windows", key="window_id"):
    """Text edit of each window object, so every shard keeps its own layout."""
    moves = dict((r[key], r) for r in rows)
    for path in sorted((ROOT / folder).glob("*.json")):
        text, changed = path.read_text(), 0
        for wid, r in moves.items():
            match = re.search(r'"id"\s*:\s*"%s"' % re.escape(wid), text)
            if not match:
                continue
            start, depth = text.rfind("{", 0, match.start()), 0
            for end in range(start, len(text)):
                depth += {"{": 1, "}": -1}.get(text[end], 0)
                if depth == 0:
                    break
            body = text[start:end]
            pattern = r'("component"\s*:\s*)"%s"' % re.escape(r["old_component"])
            new_body, n = re.subn(pattern, r'\1"%s"' % r["new_component"], body, count=1)
            if n:
                text, changed = text[:start] + new_body + text[end:], changed + 1
        if changed:
            path.write_text(text)
            print("moved %d windows in %s" % (changed, path.relative_to(ROOT)))


def main():
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    if hashlib.sha256(data).hexdigest() != SHA:
        raise SystemExit("target digest differs")
    rows = list(csv.DictReader((HERE / "windows.tsv").open(), delimiter="\t"))
    data_rows = list(csv.DictReader((HERE / "data_windows.tsv").open(), delimiter="\t"))
    if "--apply" in sys.argv:
        apply(rows)
        apply(data_rows, "research/data-windows", "data_window_id")
    img = Image(data)
    reg = dict((w["start"], w) for w in byte_progress.load_registry(ROOT)["windows"] if w["target"] == "node115")
    total = {}
    for r in rows:
        va = int(r["start"], 16)
        if r["token"] and r["token"] not in img.tokens(va):
            raise SystemExit("token missing in " + r["start"])
        if r["caller"]:
            links = [int(x, 16) for x in r["caller"].split(">")]
            if not chain(img, va, links) or r["caller_token"] not in img.tokens(links[-1]):
                raise SystemExit("caller chain missing for " + r["start"])
        if not r["token"] and not r["caller"]:
            raise SystemExit("no evidence for " + r["start"])
        w = reg[va]
        if (w["id"], w["end"], w["component"]) != (r["window_id"], int(r["end"], 16), r["new_component"]):
            raise SystemExit("registry does not show the corrected owner of " + r["start"])
        n, b = total.get(r["new_component"], (0, 0))
        total[r["new_component"]] = n + 1, b + w["end"] - va
    for k in sorted(total):
        print("transport -> %-12s %3d windows %6d B" % ((k,) + total[k]))
    moved = dict((int(r["start"], 16), r["new_component"]) for r in rows)
    data = dict((w["id"], w) for w in byte_progress.load_registry(ROOT, "research/data-windows.json")["data_windows"])
    count = {}
    for r in data_rows:
        consumer, va, w = int(r["consumer"], 16), int(r["address"], 16), data[r["data_window_id"]]
        if moved.get(consumer) != r["new_component"] or not refers(img, consumer, va):
            raise SystemExit("consumer evidence missing for " + r["data_window_id"])
        if (w["address"], w["component"]) != (va, r["new_component"]):
            raise SystemExit("data registry does not show the corrected owner of " + r["data_window_id"])
        n, b = count.get(r["new_component"], (0, 0))
        count[r["new_component"]] = n + 1, b + w["size"]
    for k in sorted(count):
        print("transport -> %-12s %3d data windows %5d B" % ((k,) + count[k]))
    controls = [
        "text:struct variant GossipPriorityGasAuctionChange::EnableAndRestart with 2 elements" in img.tokens(0x28b49a0),
        chain(img, 0x1a12480, [0x4692ec0]),
        chain(img, 0x28b49a0, [0x226f620, 0x2baeb50]),
        "field:gpa" in img.tokens(0x2885ad0),
        refers(img, 0x1a12480, 0x748cfc),
    ]
    if any(controls):
        raise SystemExit("negative control accepted")
    print("negative controls rejected: foreign token, foreign caller, foreign caller chain, foreign caller token, foreign data reference")
    return rows


if __name__ == "__main__":
    sys.exit(0 if main() else 1)
