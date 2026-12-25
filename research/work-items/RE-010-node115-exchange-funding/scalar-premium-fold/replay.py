"""Compare Rust calls and records to the existing static #115 instruction evaluator."""
from collections import Counter
import subprocess
import sys

sys.path.insert(0, "tools")
import re014_funding_collect_115 as target

image = target.load_image()
assert image.exact_fde(target.FOLD) == (0x24e5d00, 0x24e5f87)
h = target.Harness(image)
cases = list(target.make_cases(2400))[::3]
inputs, expected = [], []
counts = Counter()


def flatten(rows):
    return [x for row in rows for x in row]


def project(harness, case):
    result, log = harness.run(case, target.FOLD)
    calls = [row for row in log if row[0] == "premium"]
    words = flatten([("call", *r[1:]) for r in calls])
    if result[0] == "ok":
        words += ["ok", *flatten(result[2])]
    else:
        assert result[0] == "panic" and result[1] in ("A", "B"), result
        words += list(result[1:])
    return " ".join(map(str, words)), calls, result


for c in cases:
    output, calls, result = project(h, c)
    counts[result[0] if result[0] == "ok" else result[1]] += 1
    answers = []
    for _, key, *_ in calls:
        bits, first, _ = target.premium_of(c, key)
        answers.extend([first, bits])
        counts["present" if first else "absent"] += 1
    fields = [c.len_a]
    prefix = [(target.sentinel_word(i), i & 1, target.sentinel_word(100+i)) for i in range(c.len0)]
    for seq in (c.oracles[:c.len_b], c.ids, sorted(c.members), flatten(prefix), answers):
        fields.extend([len(seq), *seq])
    inputs.append(" ".join(map(str, fields)))
    expected.append(output)

print(counts)
assert all(counts[k] for k in ("A", "B", "present", "absent"))
for profile in ("debug", "release"):
    actual = subprocess.check_output([f"work/i3919/{profile}/probe"],
                                     input="\n".join(inputs)+"\n", text=True).splitlines()
    assert len(actual) == len(expected)
    for i, (got, want) in enumerate(zip(actual, expected)):
        assert got == want, (i, got, want)
    print(profile, len(actual), "exact traces")
for i in range(3):
    print(cases[i].name, inputs[i], actual[i])
for addr, byte in [(0x24e5e66, 0x95), (0x24e5e6a, 0x75)]:
    mutant = target.Harness(image, {addr: byte})
    changed = [i for i in range(30) if project(mutant, cases[i])[0] != actual[i]]
    assert changed
    print(hex(addr), hex(byte), len(changed), "of 30 differ", project(mutant, cases[changed[0]])[0])
