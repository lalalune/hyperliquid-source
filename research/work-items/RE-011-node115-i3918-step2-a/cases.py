"""Synthetic boundary inputs. The callback is real Rust, only its position result is injected."""
import collections
import hashlib
import subprocess

MAX = (1 << 64) - 1
VALUES = [
    (-(1 << 63), MAX, -2, 0x89abcdef, 1),
    ((1 << 63)-1, 0, 0, 0xffffffff, 0),
    (-1, 1 << 63, -(1 << 63), 0, 1),
    (0, 0x102030405060708, (1 << 63)-1, 1 << 31, 1),
    None,
]


def oracle(bits, data, gas, result):
    # Input guard, two padding checks, then one position lookup. Error outranks output gas.
    debit = 1000 + (len(data) << 5) + len(data)
    if len(data) > 2000 or gas < debit:
        return "- gas"
    if len(data) <= 63 or any(data[:12]) or any(data[32:64-bits//8]):
        return "- error Invalid input"
    request = f"{data[12:32].hex()}@{int.from_bytes(data[32:64], 'big')} "
    if result is None:
        return request + "error position refused"
    # The success comparison adds 0x1888 to 33*len, not to the input debit.
    cost = 0x1888 + 33*len(data)
    if gas < cost:
        return request + "gas"
    payload = b"".join(value.to_bytes(32, "big", signed=index in (0, 2))
                       for index, value in enumerate(result))
    return f"{request}{cost} {payload.hex()}"


def vectors():
    for bits in [16, 32]:
        address = bytes(range(1, 21))
        for size in [0, 1, 31, 32, 33, 63, 64, 65, 1999, 2000, 2001]:
            data = (bytes(12) + address + (10010).to_bytes(32, "big") + b"\xa5"*2000)[:size]
            debit = 1000 + 33*size
            for gas in (debit-1, debit, debit+5279, debit+5280, MAX):
                for result in VALUES:
                    yield bits, data, gas, result
        for key in [0, 1, 65535, 65536, 2**31, 2**32-1, 2**32]:
            yield bits, bytes(12) + address + key.to_bytes(32, "big"), MAX, VALUES[0]
        for bit in range(65*8):
            data = bytearray(65)
            data[bit//8] = 1 << (bit % 8)
            yield bits, data, MAX, VALUES[bit % len(VALUES)]


def check(executable):
    inputs, expected = [], []
    counts = collections.Counter()
    for bits, data, gas, result in vectors():
        response = "err" if result is None else " ".join(map(str, result))
        inputs.append(f"{bits} {data.hex() or '-'} {gas} {response}")
        row = oracle(bits, data, gas, result)
        expected.append(row)
        who, status, *_ = row.split()
        counts[str(bits) + (" bypass " if who == "-" else " lookup ") +
               ("success" if status.isdecimal() else status)] += 1
    stdin = ("\n".join(inputs) + "\n").encode()
    out = subprocess.check_output([executable], input=stdin)
    for i, (want, got) in enumerate(zip(expected, out.decode().splitlines(), strict=True)):
        assert want == got, (i, inputs[i][:150], want, got)
    return dict(total=len(inputs), results=dict(counts), stdin_sha256=hashlib.sha256(stdin).hexdigest(),
                stdout_sha256=hashlib.sha256(out).hexdigest())
