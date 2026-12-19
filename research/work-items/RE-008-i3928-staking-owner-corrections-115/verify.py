"""Check the evidence for each corrected owner against the node #115 ELF and the live registry."""
import csv, hashlib, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path[:0] = [str(ROOT / "tools"), str(HERE.parent / "RE-008-i3928-staking-residual-ownership-115")]
import byte_progress  # noqa: E402
from capstone.x86 import X86_OP_MEM, X86_REG_RIP  # noqa: E402
from image115 import Image  # noqa: E402

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def refers(img, user, va):
    for i in img.md.disasm(img.read(user, img.fde[user]), user):
        for op in i.operands:
            if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP and i.address + i.size + op.mem.disp == va:
                return True
    return False


def calls(img, user, va):
    for i in img.md.disasm(img.read(user, img.fde[user]), user):
        if i.mnemonic in ("call", "jmp") and i.operands and i.operands[0].type == 2 and i.operands[0].imm == va:
            return True
    return False


def chain(img, va, links, users):
    """Each link is the only direct caller of the one below it."""
    for user in links:
        if set(users.get(va, ())) != set([user]) or not calls(img, user, va):
            return False
        va = user
    return True


def main():
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    if hashlib.sha256(data).hexdigest() != SHA:
        raise SystemExit("target digest differs")
    img = Image(data)
    rows = list(csv.DictReader((HERE / "windows.tsv").open(), delimiter="\t"))
    reg = dict((w["start"], w) for w in byte_progress.load_registry(ROOT)["windows"] if w["target"] == "node115")
    total = dict()
    users = img.callers(set(int(x, 16) for r in rows if ">" in r["caller"] for x in [r["start"]] + r["caller"].split(">")[:-1]))
    for r in rows:
        va = int(r["start"], 16)
        if r["token"] not in img.tokens(va):
            raise SystemExit("token missing in " + r["start"])
        if ">" in r["caller"]:
            links = [int(x, 16) for x in r["caller"].split(">")]
            if not chain(img, va, links, users) or r["caller_token"] not in img.tokens(links[-1]):
                raise SystemExit("caller chain missing for " + r["start"])
        elif r["caller"] and (not refers(img, int(r["caller"], 16), va) or r["caller_token"] not in img.tokens(int(r["caller"], 16))):
            raise SystemExit("caller evidence missing for " + r["start"])
        w = reg[va]
        if (w["end"], w["component"]) != (int(r["end"], 16), r["new_component"]) or w["label"].startswith("staking "):
            raise SystemExit("registry does not show the corrected owner of " + r["start"])
        n, b = total.get(r["new_component"], (0, 0))
        total[r["new_component"]] = n + 1, b + w["end"] - va
    for k in sorted(total):
        print("staking -> %-12s %3d windows %5d B" % ((k,) + total[k]))
    if "field:struct CDepositAction" in img.tokens(0x2420510) or refers(img, 0x24b7920, 0x5a8b000) or chain(img, 0x1bb8110, [0x4453a80], users):
        raise SystemExit("negative control accepted")
    print("negative controls rejected: foreign token, foreign caller, foreign caller chain")
    return rows


if __name__ == "__main__":
    sys.exit(0 if main() else 1)
