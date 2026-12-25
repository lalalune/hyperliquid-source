"""Run synthetic cases through the offline x86 model and the Rust source."""
from collections import Counter
import json
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-010-node115-exchange-builder-fees"))
import verify as fixtures

VA = 0x2D44B30


def synthetic():
    # The other fields of the batch do not reach this function.
    rows = {}
    for f in fixtures.cases():
        rows[f.shares, f.spot, f.perps] = f
    yield from rows.values()
    primary = fixtures.BUILDER
    for pos in range(20):
        other = bytearray(primary)
        other[pos] ^= 0x80
        other = bytes(other)
        for k in (other, primary):
            for amount in (0, 1, 99_999, 100_000, 2**64 - 1):
                yield fixtures.Fixture(
                    shares=((other, 1), (k, amount)), spot=(other,),
                )
    a, b, c, d, e = map(fixtures.key, range(1, 6))
    for addresses in [(d, a, e, c, b), (d, a, e, c, a), (d, a, e, c, primary)]:
        for total in (99_999, 100_000, 100_001):
            yield fixtures.Fixture(
                shares=tuple(zip(addresses, (1, 2, 3, 4, total - 10), strict=True)),
                spot=(a, b), perps=((c,), (d, e))
            )


class Runner(fixtures.Builder):
    def check(self, f):
        b, x = fixtures, fixtures.x
        self.leaf, self.fixture, self.released = False, f, []
        self.case = b.p.Case(rows=(b.p.order(),))
        self.state(0x2D417C0, f)
        cpu, m = self.cpu, self.mem
        cpu.seen.clear()
        cpu.run(VA, {x.RDI: b.RESULT, x.RSI: b.ARG + 56, x.RDX: b.SHARES,
                     x.RCX: len(f.shares), x.R8: b.ADDRESS})
        expected = int(0 < len(f.shares) <= 5)
        b.require(self.leaf == expected and self.released == [b.LEAF] * expected, "set lifetime")
        return m.read(b.RESULT, 2), 0x2C6EB00 in cpu.seen


def encode(f):
    indexes = [b"".join(keys).hex() or "-" for keys in (f.spot, *f.perps)]
    rows = [f"{v}:{k.hex()}" for k, v in f.shares]
    return " ".join([fixtures.BUILDER.hex(), *indexes, *rows]) + "\n"


def compare(executable):
    b = fixtures
    machine = Runner(b.p.load())
    lines, statuses, lookup = [], [], []
    for case in synthetic():
        lines.append(encode(case))
        tag, queried = machine.check(case)
        statuses.append(tag)
        lookup.append(queried)
    inputs = "".join(lines).encode()
    expected = "".join(f"{tag}\n" for tag in statuses).encode()
    got = subprocess.check_output([executable], input=inputs)
    b.require(got == expected and set(statuses) == {317, 318, 319, 320, 418}, "status bytes")
    return dict(node_sha256=b.TARGET, cases=len(lines), lookup_paths=sum(lookup),
                distinct_inputs=len(set(lines)), cases_by_status=Counter(map(str, statuses)),
                input_sha256=b.digest(inputs), x86_status_sha256=b.digest(expected),
                rust_status_sha256=b.digest(got), lookup_sha256=b.digest(bytes(lookup)))


if __name__ == "__main__":
    data = json.dumps(compare(sys.argv[1]), indent=2, sort_keys=True) + "\n"
    dest = HERE / "fixtures.json"
    if sys.argv[2:] == ["--capture"]:
        dest.write_text(data)
    else:
        fixtures.require(dest.read_text() == data, "unexpected differential result")
    print(data, end="")
