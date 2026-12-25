"""chains.txt: per chain the accounts, tokens and queues, then what #115 built. Lines of the pools, blocks and the state
are those of RE-011-i3918-whole-blocks."""
import importlib.util
import sys
from pathlib import Path

import scenes as S
from system import SystemChain

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("whole_blocks_gen", HERE.parent / "RE-011-i3918-whole-blocks" / "gen.py")
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
hx, tx_line = base.hx, base.tx_line


def text(name, accounts, storage, contracts, aligned, blocks, image, patches=None):
    n = SystemChain(image, accounts, storage, contracts, aligned, patches=patches)
    out = ["chain " + name]
    for who, (nonce, balance, code) in sorted(accounts.items()):
        out.append("a %s %d %d %s" % (who.hex(), nonce, balance, "system" if who in n.system else hx(code)))
    out += ["S %s %x %x" % (who.hex(), slot, value) for (who, slot), value in sorted(n.storage.items()) if value]
    out += ["contract %d %s" % (t, who.hex()) for t, who in sorted(contracts.items())]
    out += ["aligned %d %s %s" % (t, tea.hex(), erc.hex()) for t, (tea, erc) in sorted(aligned.items())]
    for lane, time, native, erc20, pools in blocks:
        n.queue(native, erc20)
        out += ["native %x %s" % (wei, user.hex()) for wei, user in native]
        for t in erc20:
            d = t["data"]
            out.append("erc20 %x %d %s %s %s" % (t["wei"], t["token"], t["system"].hex(), t["contract"].hex(), t["user"].hex())
                       + ("" if d is None else " %s %d %d %d %s" % (d["recipient"].hex(), d["gas"], d["nonce"], d["chain"], hx(d["data"]))))
        for pool, senders in sorted(pools.items()):
            for sender, txs in senders.items():
                n.insert(pool, sender, txs)
                out.append("pool %d %s" % (pool, sender.hex()))
                out += map(tx_line, txs)
        before, slots = {k: tuple(v) for k, v in n.accounts.items()}, {k: v for k, v in n.storage.items() if v}
        b = n.build(lane, time)
        assert n.queues_left() == [0, 0]
        out.append("block %d %d %d %d %d %s %s" % (lane, time, b["number"], b["base_fee"], b["gas_used"], b["parent"].hex(), b["hash"].hex()))
        for t in n.system_txs():
            r = t["receipt"]
            assert t["chain"] == 999
            out.append("system %s %s %d %d %x %s %s" % (t["sender"].hex(), t["to"].hex(), t["nonce"], t["gas"], t["value"], hx(t["input"]),
                                                        "-" if r is None else "%d %d" % r[:2]))
            out += ["l %s %s %s" % (who.hex(), ",".join(x.hex() for x in topics) or "-", hx(data)) for who, topics, data in (r[2] if r else ())]
        out += ["failed %x %d %s %d" % (wei, token, user.hex(), data) for wei, token, user, data in n.failed()]
        for r in b["results"]:
            out.append("refused %d" % r[1] if isinstance(r, tuple) else "ran %s %d %d %d" % (r["kind"], r["spent"], r["refunded"], len(r["logs"])))
        out += ["deposit %s %d %d %s" % (hash_.hex(), token, amount, user.hex()) for hash_, token, amount, user in b["deposits"]]
        out += ["action %s %s" % (hash_.hex(), user.hex()) for hash_, user in b["actions"]]
        for pool in (0, 1):
            rows, count = n.pool(pool)
            out += ["left %d %s %s" % (pool, sender.hex(), ",".join(map(str, nonces))) for sender, nonces in rows]
            out.append("count %d %d" % (pool, count))
        for who in sorted(set(before) | set(n.accounts)):
            now = n.accounts.get(who)
            if now is None:
                out.append("A %s gone" % who.hex())
            elif before.get(who) != tuple(now):
                out.append("A %s %d %d %s" % (who.hex(), now[0], now[1], "system" if who in n.system else hx(now[2])))
        out += ["S %s %x %x" % (key[0].hex(), key[1], n.storage.get(key, 0)) for key in sorted(set(slots) | set(n.storage))
                if slots.get(key, 0) != n.storage.get(key, 0)]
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
