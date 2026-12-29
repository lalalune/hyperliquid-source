"""#3925: static parent vault replay with the leader in the follower tree."""
import hashlib
import importlib.util
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PARENT = HERE.parent / "RE-001-i3925-pair23-B-vault-parent-vectors"
spec = importlib.util.spec_from_file_location("parent_vectors", PARENT / "verify.py")
p = importlib.util.module_from_spec(spec)
spec.loader.exec_module(p)
v, x = p.v, p.x


class Leader(p.Distribution):
    def step(self, row):
        if row.va == v.DIST:
            self.real |= {v.FN_DIST_FOL_GET}
            del self.calls[v.FN_DIST_FOL_GET]
            self.memory.statics[v.SLOT_MEMCMP] = v.FN_MEMCMP
            self.slots[v.FN_MEMCMP] = lambda m: v.MaxWithdrawableRig.h_memcmp(self, m)
        return super().step(row)


def leader_case(image, balance, net=0, patches=None, other=.75):
    r = Leader(image, patches)
    r.height, r.kind, r.bad_length, r.global_start = 0, "tree", False, 0
    r.before = p.amounts(0, 400_000_000)
    r.after = p.amounts(0, 380_000_000)
    r.entries = [(p.KEY(1), v.bits(other), 0, 0), (b"\xbb"*20, v.bits(.5), 0, net)]
    answer = r.call_dist(20_000_000, 400_000_000, 100_000_000, 400_000_000,
                         v.bits(0), r.entries, leader_wd=balance)
    p.require(answer[:2] == ("ok", "0x1a2"), answer)
    return dict(other_weight=other, available=balance, initial_net=net, debit=r.residual_leader_debit,
                diagnostic=getattr(r, "diagnostic", None),
                counter=v.s64(r.memory.read(x.HEAP_BASE+0x14a8, 8)),
                nets=[v.s64(r.memory.read(ptr+16, 8)) for _, ptr in r.fol_ptrs],
                lookup=v.FN_DIST_FOL_GET in r.seen, saturated=0x44aaba8 in r.seen)


def join(items):
    return ",".join(map(str, items)) or "-"


def vectors(image):
    """Project the original inputs and observed outputs. Keep the sparse cases labelled."""
    saved = json.loads((PARENT / "verification.json").read_text(encoding="utf-8"))
    _, rows, mutations = p.checks(image)
    p.require(json.loads(json.dumps(rows)) == saved["rows"], "parent rows changed")
    p.require(mutations == saved["mutations"], "parent mutations changed")
    for label, category, out in rows:
        if category == "malformed":
            continue  # A Rust slice has no separately corruptible length.
        h, kind, *rest = label
        if len(label) == 6:
            own, first, second, share = rest
            yield ["max", category, join(p.amounts(h, own, first, second)), kind or 0,
                   share, out["answer"], join(out["lookups"])]
            continue
        post, options = rest
        pre = options.get("pre", (11_000_000, 2_000_000, -1_000_000))
        weights = [] if kind == "empty" else options.get("weights", (0.25, 0.75))
        status, tag, amount, total, commissions, residual, warnings, final = out["answer"]
        if amount == "logged":
            # This row has no final basis or net observations. Preserve the two credit lists.
            final = ";".join(f"{a}:{b}" for a, b in zip(warnings, final, strict=True))
            status = "short"
        yield ["dist", category, join(p.amounts(h, *pre)), join(p.amounts(h, *post)),
               join(weights), options.get("initial_net", 12_000_000), options.get("commission", .1),
               status, out["closed"], final, join(out["lookups"]),
               total if status == "ok" else "-", residual if status == "ok" else "-",
               commissions if status == "ok" else "-"]


def probe(image):
    rows = [leader_case(image, 4_999_999), leader_case(image, 5_000_000),
            leader_case(image, 5_000_001, p.MIN+12_000_000)]
    p.require([r["nets"][1] for r in rows] == [-10_000_000, -15_000_000, p.MIN], rows)
    p.require([r["lookup"] for r in rows] == [False, True, True], rows)
    p.require([r["saturated"] for r in rows] == [False, False, True], rows)
    # For the handler cases, the leader first receives a 10M payout.
    extra = [leader_case(image, 14_999_999, other=1.25),
             leader_case(image, 15_000_000, other=1.25),
             leader_case(image, 15_000_001, p.MIN+12_000_000, other=1.25)]
    p.require([r["nets"][1] for r in extra] == [-10_000_000, -25_000_000, p.MIN], extra)
    p.require([r["counter"] for r in extra] == [15_000_000, 0, 0], extra)
    rows.extend(extra)
    p.require(image.blob[image.offset(0x44aaaf7)] == 0x29, "expected SUB")
    mutant = leader_case(image, 5_000_000, patches={0x44aaaf7: 0x01})
    p.require(mutant["nets"] == [-15_000_000, -5_000_000], mutant)
    rig, _ = p.distribution(image, 1, "tree", (0, 0, 0), weights=[-1e15], commission=-0.1)
    p.require(0x44aacef in rig.seen, "expected residual panic")
    extents = {}
    for va in (v.DIST, v.MAXWD, p.ITER, v.FN_DIST_FOL_GET):
        _, end = image.exact_fde(va)
        raw = image.blob[image.offset(va):image.offset(va)+end-va]
        extents[hex(va)] = {"end": hex(end), "sha256": hashlib.sha256(raw).hexdigest()}
    return dict(target=p.TARGET, functions=extents, rows=rows,
                mutation={"0x44aaaf7": "29 -> 01", "result": mutant})


if __name__ == "__main__":
    image = x.load_image(expected=p.TARGET)
    observed = json.dumps(probe(image), indent=2) + "\n"
    tsv = "".join("\t".join(map(str, row)) + "\n" for row in vectors(image))
    for name, data in [("records.json", observed), ("parent.tsv", tsv)]:
        path = HERE / name
        if sys.argv[1:] == ["--write"]:
            path.write_text(data, encoding="utf-8")
        p.require(path.read_text(encoding="utf-8") == data, name)
        print(name, hashlib.sha256(data.encode()).hexdigest())
