"""Run from repository root. Only the local Rust interval test runs."""
import hashlib
import json
import struct
import subprocess
import tempfile
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

P = Path(__file__).resolve().parent
NODE = Path("artifacts/node/115/hl-node")
VECTORS = Path("src/exchange/tests/data/begin_block_spot_dust_select_115.tsv")
U = 1 << 64
if not __debug__:
    raise RuntimeError("checks require assertions")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def inspect(f):
    sha = hashlib.file_digest(f, "sha256").hexdigest()
    assert sha == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
    print("RE-004 #3908 node115", sha)
    elf = ELFFile(f)

    def read(addr, count):
        f.seek(next(elf.address_offsets(addr, count)))
        return f.read(count)

    # #115 .eh_frame PC-relative sdata4 initial locations
    for record, start, size, expected, spans in [
        (0x121f078, 0x38d9ee0, 2816,
         "47617f55cebdc1117c3d6e500ce3de4628ada11885f2fb3aaf8f26dc92f95e26",
         [(0x38da4af, 0x38da503), (0x38da541, 0x38da546), (0x38da79c, 0x38da81d)]),
        (0xe9da80, 0x434f660, 297,
         "1eec3bfa5c1768fb17ea8c340eb64e771d5c4173e63db689671674beebfe4a19",
         [(0x434f695, 0x434f6ca), (0x434f74f, 0x434f789)]),
    ]:
        delta, extent = struct.unpack("<iI", read(record + 8, 8))
        assert (record + 8 + delta, extent) == (start, size)
        body = read(start, size)
        assert digest(body) == expected
        print("FDE", hex(record), hex(start), extent, expected)
        for a, b in spans:
            code = list(Cs(CS_ARCH_X86, CS_MODE_64).disasm(body[a-start:b-start], a))
            assert code[-1].address + code[-1].size == b
            for i in code:
                print(hex(i.address), i.mnemonic, *([i.op_str] if i.op_str else []))


def forward(lot, bid, ask, limit, amount, hold):
    mid = (bid & ask) + ((bid ^ ask) >> 1)
    product = amount * mid
    value = product // lot if product < U else (amount // lot) * mid
    return int(value < U and 0 < amount < lot and value <= limit
               and amount + hold < U and amount + hold <= amount)


def prior():
    base = Path("research/work-items/RE-004-i3908-spot-dust-caller")
    proof = (base/"proof.json").read_bytes()
    bodies = (base/"negative.bin").read_bytes()
    assert digest(proof) == "237fce47cd008daad988e987abf8ce192edc515605350fb39645712f1cf74fcf"
    assert digest(bodies) == "898832c544a7274981004605740d113d3802a6df69a4ad5872bf1676db3f37c3"
    for units, info in json.loads(proof)["builds"].items():
        row = info["filter"]
        off, size = row["offset"], row["size"]
        assert digest(bodies[off:off+size]) == row["sha256"]
        print("prior CGUs, extent, first nonrelocation difference, unwind, digest",
              units, size, row["first_nonrelocation_difference"], row["unwind"], row["sha256"])


def examples():
    data = VECTORS.read_bytes()
    assert digest(data) == "4c38e16270037a8fb4f5240897b4f6a2e9baa38afc97bc88f16da2bc7eb521d8"
    rows = {r.split()[0]: r.split("\t") for r in data.decode().splitlines()}
    for name in ("dust-one total-zero total-at-factor-cheap total-below-factor held "
                 "held-overflow mid-odd value-at-1e8 value-above-1e8 value-overflow "
                 "decimals-19 decimals-equal c2-new-token-1e11 c2-old-token-1e11").split():
        r = rows[name]
        token, amount, hold = map(int, r[9].split("/"))
        sz, wei = map(int, r[6].split(";")[token].split("/")[:2])
        bid, ask = map(int, r[8].split("+")[0].split("/"))
        limit = {"c2-new-token-1e11": 10**9, "c2-old-token-1e11": 10**11}.get(name, 10**8)
        assert r[11] in ("none", f"dust {token}:{amount}")
        args = (10**(wei-sz), bid, ask, limit, amount, hold)
        assert forward(*args) == int(r[11] != "none")
        print(name, r[11])
        yield args


def boundaries():
    for limit, cutoff in [(10**8, 12), (10**9, 11), (10**11, 9)]:
        assert (limit+1)*10**(cutoff-1) < U <= (limit+1)*10**cutoff
        for exp in range(20):
            lot = 10**exp
            if 0 < exp < cutoff:
                # First midpoint rejecting the largest sub-lot amount.
                a = lot - 1
                p = ((limit+1)*lot + a-1)//a
                assert (p-1)*a < (limit+1)*lot <= p*a < U and p < 2**63
                yield lot, p-1, p-1, limit, a, 0
                yield lot, p, p, limit, a, 0
            for price in (1, 2, limit, limit+1, limit+2, 2**32, 2**62, 2**63-1):
                points = {0, lot, U-1}
                for last in (((limit+1)*lot-1)//price, (U-1)//price):
                    points.update((last, last+1))
                for x in sorted(points):
                    for a in (x-1, x, x+1):
                        if 0 <= a < U:
                            for h in (0, 1, U-1):
                                yield lot, price, price+1, limit, a, h


def compare():
    cases = list(dict.fromkeys([*examples(), *boundaries()]))
    raw = "".join(" ".join(map(str, row))+"\n" for row in cases).encode()
    with tempfile.TemporaryDirectory() as tmp:
        exe = Path(tmp).resolve() / "band"
        subprocess.run(["rustup", "run", "1.95.0", "rustc", "--edition=2021", "-O",
                        P/"band.rs", "-o", exe], check=True)
        output = subprocess.check_output([exe], input=raw)
    results = {}
    for row, line in zip(cases, output.splitlines(), strict=True):
        lo, hi, take = map(int, line.split())
        assert take == forward(*row), row
        lot, bid, ask, limit, a, h = row
        assert 0 <= lo <= hi <= lot
        if lo < hi:
            for edge in (lo-1, lo, hi-1, hi):
                if 0 < edge < lot:
                    assert forward(lot, bid, ask, limit, edge, 0) == int(edge < lo or edge >= hi)
        results[row] = lo, hi, take
    print("unique cases", len(results), "mismatches 0", digest(raw), digest(output))
    for limit, exp in [(10**8, 11), (10**9, 10), (10**11, 8)]:
        for d in (exp, exp+1):
            pair = [results[10**d, 2**62, 2**62+1, limit, a, 0] for a in (3, 4)]
            print("limit", limit, "exponent", d, "amounts 3,4", pair)
            assert [x[2] for x in pair] == [int(d > exp), 1]
        assert 4 * 2**62 // 10**exp > limit
    assert results[10**6, 200000000, 200000000, 10**8, 500000, 0][2] == 1
    assert results[10**6, 100000000, 102000000, 10**8, 5000, U-1][2] == 0
    print("rejected alternatives: wide multiply-first, exclusive limit, wrapping hold")


with NODE.open("rb") as node:
    inspect(node)
prior()
compare()
