"""Every node #115 function that refers to a staking type-name constant or a staking panic path.

census.tsv holds start, size and tokens, which depend only on the ELF. The split by registered owner is printed
from the live registry and is not part of the comparison, because registrations keep changing.
"""
import argparse, collections, hashlib, json, re, struct, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.parent / "RE-008-i3928-staking-residual-ownership-115"))
from image115 import Image  # noqa: E402

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
KIND = r"(?:struct|tuple struct|enum|struct variant|tuple variant|variant|unit struct) "
ACTION = re.compile(KIND + r"(?:CValidatorAction|CSignerAction|ValidatorL1VoteAction|TokenDelegateAction|CDeposit\w*|CWithdraw\w*Action|LinkStaking\w*Action|GovVote\w*|GovPropose\w*)\b")
STATE = re.compile(KIND + r"(?:CStaking|Staking|StakingLink|CStakingPtc|CValidator(?:Profile|Stakes|State|Delegations|TotalDelegated|ChangeProfile)"
                   r"|Validator(?:State|Profile|ProfilesEpoch|L1VoteTracker|L1StreamTracker)|Epoch(?:Tracker|State|States|Values|Delegation|Vote)"
                   r"|PendingWithdrawals|Delegations|L1VoteStakes|RetiredSigner|Proposal|Vote|VoteWeight|WeiNonce|TreasuryStakerConfig)(?: |$)")
PATH = re.compile(r"l1/src/(?:staking\.rs|c_staking/.*)$")


def kind(s):
    return "path" if PATH.match(s) else "action" if ACTION.match(s) else "state" if STATE.match(s) else None


def constants(img):
    out = dict()
    for at, ptr in img.rela.items():
        if at + 8 in img.rela:
            continue
        raw = img.read(at + 8, 8)
        size = struct.unpack("<Q", raw)[0] if len(raw) == 8 else 0
        if 8 < size < 160 and img.section(ptr)[0] == ".rodata":
            s = img.read(ptr, size).decode("latin-1")
            if kind(s):
                out[at] = s
    return out


def references(img, wanted):
    text = img.sec[".text"]
    code = bytes(img.data[text[4]:text[4] + text[5]])
    out = collections.defaultdict(set)
    for p in range(1, len(code) - 4):
        if code[p - 1] & 0xC7 == 5:
            s = wanted.get(text[3] + p + 4 + int.from_bytes(code[p:p + 4], "little", signed=True))
            f = img.function(text[3] + p) if s else None
            if f is not None:
                out[f].add(s)
    return out


def owners():
    reg = json.loads((ROOT / "research/byte-windows.json").read_text(encoding="utf-8"))
    rows = list(reg["windows"])
    for shard in reg["shards"]:
        rows += json.loads((ROOT / shard).read_text(encoding="utf-8"))["windows"]
    return dict((w["start"], (w["component"], w.get("dependency"))) for w in rows if w["target"] == "node115")


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args(argv)
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    if hashlib.sha256(data).hexdigest() != SHA:
        raise SystemExit("target digest differs")
    img = Image(data)
    wanted = constants(img)
    found = references(img, wanted)
    confirmed = dict()
    for f, names in found.items():
        seen = set(t.split(":", 1)[1] for t in img.tokens(f))
        names = sorted(n for n in names if n in seen)
        if names:
            confirmed[f] = names
    text = "start\tbytes\tkinds\ttokens\n" + "".join(
        "%#x\t%d\t%s\t%s\n" % (f, img.fde[f], ",".join(sorted(set(map(kind, n)))), "; ".join(n)) for f, n in sorted(confirmed.items()))
    if args.write:
        (HERE / "census.tsv").write_text(text, encoding="utf-8")
    elif (HERE / "census.tsv").read_text(encoding="utf-8") != text:
        raise SystemExit("census.tsv does not reproduce")
    print("%d constants, %d functions by byte scan, %d confirmed by disassembly, %d B"
          % (len(wanted), len(found), len(confirmed), sum(img.fde[f] for f in confirmed)))
    reg, count, size = owners(), collections.Counter(), collections.Counter()
    for f, names in confirmed.items():
        ks = set(map(kind, names))
        k = ("action only" if ks == {"action"} else "state or path",
             "uncompared" if f not in reg else reg[f][1] or reg[f][0])
        count[k] += 1
        size[k] += img.fde[f]
    for k in sorted(count, key=lambda k: (k[0], -size[k])):
        print("live registry  %-14s %-18s %4d functions %8d B" % (k[0], k[1], count[k], size[k]))
    return confirmed


if __name__ == "__main__":
    sys.exit(0 if main() else 1)
