"""Interpret #115 eth_getLogs on synthetic inputs. Run from repository root."""
import json
import sys

sys.path.insert(0, "research/work-items/RE-011-i3922-get-logs-scan")
import scan

BINARY = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
image = scan.x.load_image(expected=BINARY)
assert image.fde(scan.POLL) == (0x2A2CB70, 0x2A2F0C7)
assert image.fde(0x16BFFA0) == (0x16BFFA0, 0x16C0596)
assert image.relative()[0x64E21C8] == 0x16BFFA0
assert image.relative()[0x64E0F70] == 0x15ED960

def interpret(case, patches=None):
    interpreter = scan.Scan(image, patches)
    result = interpreter.run(case)
    result["clock_reads"] = interpreter.clock_reads
    return result


def cases():
    blocks = {str(n): {"receipts": []} for n in range(6, 12)}
    for name, budget, clock in [
        ("millisecond-borrow", .001, [4.999, 5.0]),
        ("microsecond-borrow", .000001, [1.999999, 2.0]),
        ("nanosecond", 1e-9, [0.0, 1e-9]),
        ("negative-budget", -1., [9., 9.5]),
        ("sub-ns-below-half", 4e-10, [0., 1e-9]),
        ("sub-ns-above-half", 6e-10, [0., 1e-9]),
        ("sub-ns-before-rounding", 4e-10, [0., 0.]),
        ("expire-at-threshold", .75, [.4, 1.15]),
        ("one-ns-before", .75, [.4, 1.149999999]),
        ("clock-regressed", 2., [9., 8.9]),
        ("regressed-zero", 0., [9., 8.9]),
        ("expire-second", 1., [9., 9., 10.]),
        ("cumulative-time", 2.5, [3., 5.499999999, 5.5]),
        ("fractional-ms", .99999, [0., 1.]),
    ]:
        yield {"name": name, "from": 6, "to": 11, "budget": budget,
               "clock": clock, "permit": "acquired", "blocks": blocks}

    for name, now in [("timeout-beats-short-read", 1.), ("short-read-first", .999)]:
        yield {"name": name, "from": 6, "to": 11, "budget": 1., "clock": [0., now],
               "permit": "acquired", "blocks": {}}

    # Bits recovered from interpreted 0x1452d50 and 0x1452780 by
    # RE-011-node115-i3922-a/oracle.py for address 1, topics 1,2,3,4.
    bits = [1437, 1550, 1834, 234, 1514, 1558, 1006, 1222, 1862, 518, 622, 1274, 535, 907, 1702]
    exact = sum(1 << i for i in bits)
    one = {"address": 1, "data": 0, "topics": [1, 2, 3, 4]}
    other = {"address": 2, "data": 0, "topics": [4, 3, 2, 1]}
    positions = [[1], [2], [3], [4]]
    for name, bloom, addresses, topics, size in [
        ("admitted-or", exact, [2, 1], [[1, 4], [3, 2], [], [4, 1]], 0),
        ("positional-after-hit", exact, [1], [[4], [], [], [1]], 0),
        ("skip-oversized", 0, [1], [], 524288),
        ("charge-oversized", exact, [1], [], 524288),
        ("wildcard-no-bloom", 0, [], [], 0),
        *[(f"clear-{i}", exact ^ (1 << i), [1], positions, 0) for i in bits],
    ]:
        spec = {"bloom": bloom.to_bytes(256, "big").hex(), "txs": 1,
                "receipts": [[other], [dict(one, data=size)]]}
        yield {"name": name, "from": 6, "to": 6, "addresses": addresses, "topics": topics,
               "blocks": {"6": spec}}


if __name__ == "__main__":
    vectors = list(cases())
    results = [interpret(v) for v in vectors]
    for row in results:
        print(json.dumps(row, sort_keys=True))
    for site, before, after in [
        (0x2A2DB99, 0x85, 0x84),  # jne -> je (finite elapsed treated as zero)
        (0x2A2E616, 0x82, 0x86),  # jb -> jbe
        (0x16C01D4, 0x73, 0xEB),  # jae -> jmp (force no transaction)
    ]:
        assert image.blob[image.offset(site)] == before
        changed = [v["name"] for v, row in zip(vectors, results)
                   if interpret(v, {site: after}) != row]
        assert changed, hex(site)
        print(f"0x{site:x} ({before:02x}->{after:02x}): {changed}", file=sys.stderr)
