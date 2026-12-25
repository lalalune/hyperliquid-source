"""cases.txt lines: input rows, then what #115 answered."""
import random
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import cases as K
from node import EMPTY_HASH, Node, keccak256

hx = lambda b: b.hex() or "-"  # noqa: E731


def shortened(case, image):
    """The same case with too little gas for its last transaction: the limit falls between the two ends of the run."""
    rows = text(case, image)[0]
    last = [r.split() for r in rows if r.split()[0] in ("success", "revert", "halt", "refused")][-1]
    t = case["txs"][-1]
    if last[0] != "refused":
        low = K.intrinsic(t)
        t["gas"] = random.Random(case["name"]).randrange(low, max(int(last[2]), low + 1))
    case["name"] += "-short"
    return case


def text(case, image, patches=None):
    n = Node(image, case["accounts"], case["storage"], chain=case["chain"], time=case["time"], number=case["number"],
             big=case["big"], patches=patches)
    out = ["case %s %d %d %d %d" % (case["name"], case["chain"], case["number"], case["time"], case["big"])]
    for who, (nonce, balance, code) in sorted(case["accounts"].items()):
        out.append("a %s %d %d %s" % (who.hex(), nonce, balance, hx(code)))
    for (who, slot), value in sorted(case["storage"].items()):
        if value:
            out.append("s %s %x %x" % (who.hex(), slot, value))
    n.storage = {k: v for k, v in n.storage.items() if v}
    for tx in case["txs"]:
        out.append("tx %d %s %d %s %s %d %d %d %d %s %s" % (
            tx["type"], "-" if tx["chain"] is None else tx["chain"], tx["nonce"], tx["from"].hex(),
            "-" if tx["to"] is None else tx["to"].hex(), tx["value"], tx["gas"], tx["max_fee"], tx["tip"], hx(tx["data"]),
            ",".join(":".join([w.hex()] + ["%x" % k for k in keys]) for w, keys in tx["access"]) or "-"))
        accounts, storage = {k: tuple(v) for k, v in n.accounts.items()}, dict(n.storage)
        r = n.transact(tx)
        if r["kind"] == "refused":
            tag = r["words"][0]
            # The payload words that the variant defines; the rest of the slot is not written.
            out.append("refused %d" % tag)
            continue
        reason = r["reason"]
        reason = "-" if reason is None else str(reason) if isinstance(reason, int) else "%s.%d" % reason \
            if reason[0] == 0 else "10:" + reason[1].hex() if reason[0] == 10 else str(reason[0])
        out.append("%s %s %d %d %d %d %s %s" % (r["kind"], reason, r["spent"], r["refunded"], r["floor"], r["state"],
                                              "-" if r["created"] is None else r["created"].hex(), hx(r["output"])))
        for who, topics, data in r["logs"]:
            out.append("l %s %s %s" % (who.hex(), ",".join(t.hex() for t in topics) or "-", hx(data)))
        for who in sorted(set(accounts) | set(n.accounts)):
            now = n.accounts.get(who)
            if now is None:
                out.append("A %s gone" % who.hex())
            elif accounts.get(who) != tuple(now):
                out.append("A %s %d %d %s" % (who.hex(), now[0], now[1], hx(now[2])))
        for key in sorted(set(storage) | set(n.storage)):
            if storage.get(key, 0) != n.storage.get(key, 0):
                out.append("S %s %x %x" % (key[0].hex(), key[1], n.storage.get(key, 0)))
    return out, n


if __name__ == "__main__":
    from x86_115 import load_image
    image = load_image()
    start = int(sys.argv[3]) if len(sys.argv) > 3 else 0
    which = (K.written() if not start else []) + K.drawn(int(sys.argv[1]), start)
    bad = 0
    with open(sys.argv[2], "w") as f:
        for c in which:
            try:
                if len(sys.argv) > 4:
                    shortened(c, image)
                f.write("\n".join(text(c, image)[0]) + "\n")
            except Exception as e:  # noqa: BLE001
                bad += 1
                print(c["name"], type(e).__name__, str(e)[:200])
    print(len(which), "cases", bad, "failed")
