"""Compare table predictions and Storage call chain directly to Linux #115."""
import argparse
from collections import Counter
import csv
from hashlib import sha256
import json
from pathlib import Path
import re
import struct
import sys

if not __debug__:
    raise SystemExit("Assertions required")
sys.path.insert(0, "tools")
import unwind_compare_115 as unwind

HERE = Path(__file__).resolve().parent
ITEMS = Path("research/work-items")
CODE = Path("src/node115-db/src/block_reader/block_contents")
UPSTREAM = Path("src/node115-db/vendor/zstd-sys-2.2.0+zstd.1.6.0/zstd")
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SOURCES = {
    "zstd.rs": "7aea6476f73af3a12a78d8c3e13440c3b84742c0fea818d7cd6ad5d98f776b59",
    "zstd/fse.rs": "84786c51db7d04a8c976be6f51e221956021d6a402e94a94819417bbebe12457",
    "zstd/literals.rs": "56d35dd773c6938db8089f39c84cd49fc902a61b72612a9e9cbd96926d5b41bc",
    "zstd/sequences.rs": "669b8a66b142a1d925b738bf18c7d1c92e18f56c50a32b05c8cdbe2c8cb6b8f4",
}


def pinned(path, digest):
    data = path.read_bytes()
    assert sha256(data).hexdigest() == digest, path
    return data.decode()


def records(elf, prior):
    assert prior["target"] == TARGET == unwind.SHA256
    assert prior["base"] == "d4566b0aaf3c228b9e6c77965a486df9ebc61e9d"
    for start in (0x616c010, 0x628dee0, 0x628cec0, 0x62aa0a0):
        row = prior["bodies"][hex(start)]
        assert elf.fdes[start]["fde"] == row["fde"]
        assert start + row["size"] == elf.fdes[start]["end"]
        assert sha256(elf.body(start, row["size"])).hexdigest() == row["sha256"]
    for start, length, digest in (
        (0x62a04b0, 1841, "15e883f4f93733698240b23445a15ec8c256c34b999d3a783c1c1d343954421f"),
        (0x62a9ce0, 956, "db505527a7a99f6d1a7ae0c30fa190a2190d5e3dc7ef393f4106aa515788b387"),
        (0x629f1c0, 313, "c3baa9af6799230eb9bd33d02999471deeb94c9bf6ce30a5190207fb9d67eab6"),
    ):
        assert start + length == elf.fdes[start]["end"]
        assert sha256(elf.body(start, length)).hexdigest() == digest
    for start, site, goal in (
        (0x616c010, 0x616c1c6, 0x628dee0),
        (0x628dee0, 0x628deee, 0x628cec0),
        (0x628cec0, 0x628d432, 0x62aa0a0),
        (0x62aa0a0, 0x62aa100, 0x62a04b0),
        (0x62aa0a0, 0x62aa150, 0x62a9ce0),
        (0x62a04b0, 0x62a0baa, 0x629f1c0),
    ):
        assert start <= site and site + 5 <= elf.fdes[start]["end"]
        call = elf.body(site, 5)
        assert call == b"\xe8" + struct.pack("<i", goal - site - 5)
        assert call != b"\xe8" + struct.pack("<i", goal + 1 - site - 5)
        if start in (0x616c010, 0x628dee0, 0x628cec0):
            assert prior["calls"][hex(site)][:2] == [hex(start), hex(goal)]
        print(f"{start:#x} site {site:#x} calls {goal:#x}")


def tables(elf, rows):
    pinned(UPSTREAM/"LICENSE", "7055266497633c9025b777c78eb7235af13922117480ed5c674677adc381c9d8")
    header = pinned(UPSTREAM/"lib/common/zstd_internal.h",
                    "ddf2dfe9067ebf16e155a976afdb41d7ed2c2c6e2f2d52993792db9e71bd8f06")
    header += pinned(UPSTREAM/"lib/decompress/zstd_decompress_internal.h",
                     "2f04069139f96d8f0b0684b4efc346ac1156c618b628920c1d7134b1ebae2f39")

    def array(name):
        body = re.search(name + r"\[[^]]+\]\s*=\s*\{([^}]+)\}", header)[1]
        return [int(part, 0) for part in body.split(",") if part.strip()]

    ro = elf.secs[".rodata"]
    assert len(rows) == 160
    for kind, addr, site, op, log in (
        ("LL", 0x9839c0, 0x62a9f70, "488d3d", 6),
        ("OF", 0x9838a0, 0x62a9ea1, "488d0d", 5),
        ("ML", 0x983680, 0x62a9f24, "488d05", 6),
    ):
        assert 0x62a9ce0 <= site <= elf.fdes[0x62a9ce0]["end"] - 7
        assert elf.body(site, 7) == bytes.fromhex(op) + struct.pack("<i", addr-site-7)
        assert elf.body(site, 7) != bytes.fromhex(op) + struct.pack("<i", addr-site-6)
        norm = array(kind+"_defaultNorm")
        bases, widths = array(kind+"_base"), array(kind+"_bits")
        want = struct.pack("<HBBI", 1, 1, 1, log)
        selected = [r for r in rows if r["kind"] == kind]
        assert len(selected) == 1 << log
        symbols = Counter()
        for state, r in enumerate(selected):
            assert int(r["state"]) == state
            sym, base, extra, bits, low, high = [
                int(r[k]) for k in ("symbol", "base", "extra", "bits", "begin", "end")
            ]
            symbols[sym] += 1
            assert bases[sym] == base and widths[sym] == extra
            assert high < 1 << log and high-low+1 == 1 << bits
            want += struct.pack("<HBBI", low, extra, bits, base)
        assert dict(symbols) == {i: abs(n) for i, n in enumerate(norm)}
        i = ro["offset"] + addr - ro["address"]
        actual = elf.data[i:i+len(want)]
        assert want == actual
        for pos in range(0, len(want), 8):
            alternate = bytearray(want)
            alternate[pos] ^= 1
            assert alternate != actual
        print(f"{kind} at {addr:#x} via {site:#x} states={len(selected)} "
              f"bytes={len(want)} sha256={sha256(want).hexdigest()}")


def main():
    ap = argparse.ArgumentParser(allow_abbrev=False)
    ap.add_argument("--proposal", type=Path, default=Path("."))
    args = ap.parse_args()
    prior = ITEMS / "RE-009-i3910-zstd43"
    binding = json.loads(pinned(prior/"records.json",
                         "c9e12815f236b70fe25e934e0e1d0995e68c786b3f2681097cb0e52b5cbc4abe"))
    build = (HERE/"build.log").read_text()
    for name, digest in SOURCES.items():
        pinned(args.proposal/CODE/name, digest)
        assert digest in build
    for name, digest in (
        ("cases.txt", "77d35c6d5836b57d389628f296c064dc64cfd9ca16c45a6550655235d35eb665"),
        ("expected.txt", "32f5ac5e436d42881825bc7efc0ced89d712813735e32c2b373f55d8d76558c5"),
    ):
        pinned(prior/name, digest)
        assert digest in build
    assert "5 passed; 0 failed" in build
    assert build.count("decoded=XYZZZZ") == build.count("decoded=XYZYZY") == 2
    for name in ("harness.rs", "reference.cc", "dictionary.cc"):
        assert sha256((HERE/name).read_bytes()).hexdigest() in build
    rows = pinned(HERE/"tables.tsv", "97cd6dbdf8da40661c57281951b943c8c0e754abfb193dc7af751e49aaf238d3")
    assert sha256(rows.encode()).hexdigest() in build
    elf = unwind.load_target()
    print("Linux #115", TARGET)
    records(elf, binding)
    tables(elf, list(csv.DictReader(rows.splitlines(), delimiter="\t")))
    replay = (HERE/"replay.log").read_text()
    for name, n, diff in (("probe", 1331, 12), ("post", 1331, 0),
                          ("fast-initial", 6573, 350), ("scalar-initial", 6573, 0)):
        raw = (HERE/(name+".log")).read_text()
        line, = (s for s in raw.splitlines() if s.startswith("count "))
        assert line in replay and line.startswith(f"count {n} differences {diff} transcript SHA256 ")
        print(name, line)
    gaps = pinned(HERE/"gaps.tsv", "0a46cd8e3b3486f5571542f8bb0b3e7431efaa5f1d39906ee7f14ccc1128437c")
    assert sha256(gaps.encode()).hexdigest() in replay
    differing = list(csv.DictReader(gaps.splitlines(), delimiter="\t"))
    assert len(differing) == len({r["flipped_bit"] for r in differing}) == 350
    assert all(r["sample"] == "2" and r["fallback"] == r["rust"] == "error"
               and int(r["native_n"]) > 0 for r in differing)
    print("7 FDE extents, 6 calls, 3 LEAs, 160 generated states, 163 altered records rejected")
    print("Strict four-stream termination gap retained for 350 damaged inputs")


if __name__ == "__main__":
    main()
