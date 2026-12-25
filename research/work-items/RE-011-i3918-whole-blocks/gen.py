"""chains.txt: per chain the accounts, then per block what went into the pools and what #115 built."""
import sys

import chains as S
from builder import Chain, keccak256  # noqa: F401

hx = lambda b: b.hex() or "-"  # noqa: E731


def tx_line(tx):
    return "tx %d %s %d %s %s %d %d %d %d %s %s %d %064x %064x" % (
        tx["type"], "-" if tx["chain"] is None else tx["chain"], tx["nonce"], tx["from"].hex(),
        "-" if tx["to"] is None else tx["to"].hex(), tx["value"], tx["gas"], tx["max_fee"], tx["tip"], hx(tx["data"]),
        ",".join(":".join([w.hex()] + ["%x" % k for k in keys]) for w, keys in tx["access"]) or "-",
        tx["parity"], tx["r"], tx["s"])


def text(name, accounts, blocks, image, patches=None):
    n = Chain(image, accounts, {}, patches=patches)
    out = ["chain " + name]
    for who, (nonce, balance, code) in sorted(accounts.items()):
        out.append("a %s %d %d %s" % (who.hex(), nonce, balance, hx(code)))
    for (who, slot), value in sorted(n.storage.items()):
        out.append("S %s %x %x" % (who.hex(), slot, value))
    for lane, time, pools in blocks:
        for pool, senders in sorted(pools.items()):
            for sender, txs in senders.items():
                n.insert(pool, sender, txs)
                out.append("pool %d %s" % (pool, sender.hex()))
                out += map(tx_line, txs)
        accounts_before, storage = {k: tuple(v) for k, v in n.accounts.items()}, {k: v for k, v in n.storage.items() if v}
        b = n.build(lane, time)
        out.append("block %d %d %d %d %d %s %s" % (lane, time, b["number"], b["base_fee"], b["gas_used"], b["parent"].hex(),
                                                   b["hash"].hex()))
        for r in b["results"]:
            out.append("refused %d" % r[1] if isinstance(r, tuple) else "ran %s %d %d %d" % (
                r["kind"], r["spent"], r["refunded"], len(r["logs"])))
        for hash_, token, amount, user in b["deposits"]:
            out.append("deposit %s %d %d %s" % (hash_.hex(), token, amount, user.hex()))
        for hash_, user in b["actions"]:
            out.append("action %s %s" % (hash_.hex(), user.hex()))
        for pool in (0, 1):
            rows, count = n.pool(pool)
            for sender, nonces in rows:
                out.append("left %d %s %s" % (pool, sender.hex(), ",".join(map(str, nonces))))
            out.append("count %d %d" % (pool, count))
        for who in sorted(set(accounts_before) | set(n.accounts)):
            now = n.accounts.get(who)
            if now is None:
                out.append("A %s gone" % who.hex())
            elif accounts_before.get(who) != tuple(now):
                out.append("A %s %d %d %s" % (who.hex(), now[0], now[1], "system" if who in n.system else hx(now[2])))
        for key in sorted(set(storage) | set(n.storage)):
            if storage.get(key, 0) != n.storage.get(key, 0):
                out.append("S %s %x %x" % (key[0].hex(), key[1], n.storage.get(key, 0)))
    return out, n


if __name__ == "__main__":
    from x86_115 import load_image
    image = load_image()
    count, path, start = int(sys.argv[1]), sys.argv[2], int(sys.argv[3]) if len(sys.argv) > 3 else 0
    which, bad = ([] if start else list(S.written())) + list(S.drawn(count, start)), 0
    with open(path, "w") as f:
        for c in which:
            try:
                f.write("\n".join(text(*c, image)[0]) + "\n")
            except Exception as e:  # noqa: BLE001
                bad += 1
                print(c[0], type(e).__name__, str(e)[:300])
    print(len(which), "chains", bad, "failed")
