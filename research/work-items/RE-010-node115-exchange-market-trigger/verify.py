"""RE-010. Does an exactly aligned trigger bound advance by a tick? Node #115."""
import argparse
from collections import Counter
import importlib.util
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
SOURCE = HERE.parent/"RE-010-node115-exchange-perp-orders"/"verify.py"
spec = importlib.util.spec_from_file_location("perp_orders", SOURCE)
p = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = p
spec.loader.exec_module(p)
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
p.require(TARGET == p.TARGET, "node #115")
OUT = p.OUT = p.WORK/"market-trigger"
EDGES = {
    0x2d417c0: (0x2894ca3, 0x2891e00, 0x2891f1d),
    0x59308b0: (0x517ac6d, 0x5a00e70, 0x5a00f8d),
    0x59316a0: (0x517bd5d, 0x5a00e70, 0x5a00f8d),
}


def cases():
    # 555,555,555 * 9,000 fits, but the same lots times 9,001 exceeds 5e12.
    for trigger, price, cap in ((10_000, 9000, 9000), (100_000, 90_000, 90_000),
                                (1_000_000, 900_000, 900_000),
                                (10_000_000, 9_000_000, 9_000_000)):
        for d in (2, 0, 6):
            for buy in (0, 1):
                # Include both sides of the aligned and next-tick crossings.
                point = cap if not buy else trigger*11//10
                tick = min(10**max(0, len(str(point))-5), 10**(6-d))
                for n in sorted({5_000_000_000_000//(point+delta)+i
                                 for i in (0, 1) for delta in (0, tick)}, reverse=True):
                    for market, kind in ((1, 1), (1, 0), (0, 1)):
                        order = p.order(d=d, price=price, lots=n, buy=buy,
                                        trigger=trigger, kind=kind, market=market)
                        yield p.Case(rows=(order,), decimals=d, leverage=9, oracle=trigger)


def run(image):
    tasks = list(cases())
    OUT.mkdir(parents=True, exist_ok=True)
    inputs = "".join(f.line()+"\n" for f in tasks).encode()
    (OUT/"inputs").write_bytes(inputs)
    result = dict(target=TARGET, inputs=p.digest(inputs), batches=len(tasks), paths={})
    baseline = None
    for entry, (call, bound, site) in EDGES.items():
        raw = p.blob(image, call, 5)
        p.require(image.fde(call)[0] == p.PATHS[entry][0], "row")
        p.require(raw[0] == 0xe8 and call+5+struct.unpack("<i", raw[1:])[0] == bound, "bound")
        start, end = image.exact_fde(bound)
        p.require(p.blob(image, site-2, 4) == bytes.fromhex("480f44d0"), "bid cmove")
        replay = p.Replay(image)
        rows = [replay.run(entry, task) for task in tasks]
        if baseline is not None:
            p.require(rows == baseline, "differing layouts")
        baseline = rows
        data = "".join(r+"\n" for r in rows).encode()
        (OUT/f"{entry:x}.target").write_bytes(data)
        # Force the unincremented quotient by copying RAX on nonzero side.
        mutant = p.Replay(image, {site: 0x45})
        changed = [mutant.run(entry, tasks[i]) for i in (3, 4)]
        p.require(all(rows[i].startswith("108 ") and v.startswith("418 ")
                      for i, v in zip((3, 4), changed, strict=True)), "aligned ask")
        counts = Counter(r.split()[0] for r in rows)
        print(hex(entry), len(rows), dict(counts), "aligned ask", rows[3], flush=True)
        result["paths"][hex(entry)] = dict(sha256=p.digest(data), counts=counts,
            call=hex(call), raw=raw.hex(), start=hex(bound), end=hex(end),
            fde_sha256=p.digest(p.blob(image, start, end-start)),
            control=dict(site=hex(site), old="44", new="45", cases=[3, 4],
                         before=rows[3:5], after=changed))
    result["rust"] = p.compare(baseline)
    print(TARGET, len(tasks)*len(EDGES), "matches, 6 changed cases")
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--save", action="store_true")
    path = HERE/"records.json"
    data = json.dumps(run(p.load()), sort_keys=True, indent=2)+"\n"
    if parser.parse_args().save:
        path.write_text(data)
    else:
        p.require(data == path.read_text(), "record drift")
