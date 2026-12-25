"""Compare full and child decoders with the static #115 parent."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "rpc-pair-stores"))
from check import run, sites, bodies, rpc

maximum = (1 << 64) - 1
rows, traces = [], []
for index, edges in sites.items():
    for field, first in enumerate(["", "fa", "fd0123456789abcdef"]):
        prefix = bytes([0, 1, index]) + bytes.fromhex(first)
        cost = 28 if field else 20
        tails = [(b"", (0, 1))]
        for marker, width in [(251, 2), (252, 4), (253, 8)]:
            for n in range(width):
                tails.append((bytes([marker])+b'\x55'*n, (0, width-n)))
        for marker, found in [(254, 4), (255, 12)]:
            for size in (1, 8, 9, 17):
                tails.append((bytes([marker])+b'\x55'*(size-1), (3, 3 if size < 9 else 2, found)))
        for tail, detail in tails:
            wire = prefix + tail
            for limit, prior in [(cost, 0), (cost-1, 0), (maximum, maximum-cost),
                                 (maximum, maximum-cost+1)]:
                left, charge, record, calls = run(wire, limit, prior)
                assert calls == set(edges[:1+bool(field)])
                assert int.from_bytes(record[:8], 'little') == 5
                tag = record[8]
                actual = {0: (0, int.from_bytes(record[16:24], 'little')),
                          2: (2,), 3: (3, record[9], record[10])}[tag]
                assert actual == (detail if prior+cost <= limit else (2,)), (wire.hex(), limit, prior, actual, detail, record.hex())
                assert charge == prior+cost-8*int(prior+cost > maximum)
                assert left == len(tail)-int(tag != 2 and 0 < len(tail) < 9)
                rows.append(f"{limit} {prior} {wire.hex()}")
                traces.append(" ".join(map(str, (left, charge, *actual))))
rpc.compare(rows, traces)
bodies([rpc.helper])

# Change each reader-success comparison to accept UnexpectedEnd.
for index, edges in sites.items():
    for field, address in enumerate(edges):
        wire = bytes([0, 1, index]) + bytes([42])*field
        site = address+12
        assert rpc.img.blob[rpc.img.offset(site)] == 18
        def signature(patch):
            left, charge, record, calls = run(wire, 28, patch=patch)
            return left, charge, record[:8].hex(), sorted(map(hex, calls))
        old, new = signature(None), signature({site: 0})
        assert old != new
        print("rejected", hex(site), 0, wire.hex(), old, new)
