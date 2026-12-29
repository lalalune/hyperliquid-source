"""Synthetic oracle inputs for the native and #115 instruction-model checks."""

from pathlib import Path
import sys

ITEMS = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ITEMS / "RE-012-i11358-state-file-cancels"))
import mp  # noqa: E402

SHAPES = (0, 1, 64, 65)
EPOCH = "1970-01-01T00:00:00"
STAMPS = (None, EPOCH, EPOCH + ".001", EPOCH + ".999", "2024-01-02T03:04:05.678", EPOCH)
WORDS = ((0xF6401A, 0, 0), (0xF6401A, 0, 0), (0xF6401A, 0, 1_000_000),
         (0xF6401A, 0, 999_000_000), (16580646, 11045, 678_000_000), (0xF6401A, 0, 0))


def price(i, explicit):
    result = mp.Map()
    stamp = STAMPS[i]
    if stamp and (explicit or stamp != EPOCH):
        result.put("u", stamp)
    result.put("p", 100 + i)
    result.put("d", 300 + i)
    return result


def build(base, sizes, explicit, swapped=False):
    state = mp.load(base)
    locus = state["exchange"]["locus"]
    original, = locus["cls"]
    rows = []
    for n in sizes:
        row = mp.load(mp.dump(original))
        oracle = row["oracle"]
        average = oracle["lmpe"][0][1]
        guard = oracle["mpcg"][0][1]

        def averages(first, value):
            pairs = []
            for j in range(n):
                v = mp.Map(average)
                v.put("num", float(value + j))
                v.put("n_samples", 97 + j)
                pairs.append([first + j, v])
            return pairs

        oracle.put("pxs2", [[price(3 * i + j, explicit) for j in range(3)] for i in range(2)])
        oracle["msoe"].put("e", averages(1, 11))
        oracle.put("lmpe", averages(7, 21))
        for key, start in (("psro", 41), ("pmpo", 51), ("pmep", 61)):
            oracle.put(key, [[start + j, start + 127 + j] for j in range(n)])
        oracle.put("mpcg", [[mp.Map([("p", [31 + j, "Mark"])]), mp.Map(guard)] for j in range(n)])
        if swapped and n == 65:
            a, b = oracle["pmpo"], oracle["pmep"]
            oracle.put("pmep", a)
            oracle.put("pmpo", b)
        rows.append(row)
    locus.put("cls", rows)
    return mp.dump(state)
