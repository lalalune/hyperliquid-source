"""Check the node #115 tree walk, its candidate recheck and the model."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import runpy
import struct
import subprocess


ROOT = Path(__file__).resolve().parents[3]
NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START = 0x5d4ec40
MASK = (1 << 64) - 1
SIGN = 1 << 63


def require(ok, label):
    if not ok:
        raise ValueError(label)


def cmp_flags(x, y):
    """Signed less-than (SF xor OF), equality (ZF) for a qword CMP."""
    y &= MASK
    result = (x - y) & MASK
    sf = bool(result & SIGN)
    of = bool((x ^ y) & (x ^ result) & SIGN)
    return sf != of, result == 0


def negative_walk(d):
    # 0x5d4ecaa jge, 0x5d4ecb9 jle, 0x5d4ecbf js
    lt, _ = cmp_flags(d, 0x80000000)
    if not lt:
        return False
    lt, eq = cmp_flags(d, -0x80000001)
    if lt or eq:
        return True
    return bool(d & 0x80000000)


def negative_recheck(d):
    # 0x5d4ed04 jg, 0x5d4ed0d jl, 0x5d4ed14 cmovs
    lt, eq = cmp_flags(d, 0x7fffffff)
    if not (lt or eq):
        return False
    lt, _ = cmp_flags(d, -0x80000000)
    if lt:
        return True
    return bool(d & 0x80000000)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    root = parser.parse_args().root
    base = root / "research/work-items"
    target = root / "artifacts/node/115/hl-node"
    image = target.read_bytes()
    require(sha256(image).hexdigest() == NODE, "node #115")
    print("node115", NODE)
    read = runpy.run_path(str(base / "RE-001-node115-l1map-pairs/rebuild.py"))["read_va"]
    packet = base / "RE-002-node115-rocksdb-snappy-source-link"
    report = json.loads((packet / "linked-comparison.json").read_bytes())
    require(report["target_sha256"] == NODE, "prior digest")
    row, = [r for r in report["records"] if r["start"] == START]
    source, = row["builds"]
    require(source["unit"].endswith("-db_impl.o") and "_Rb_tree" in source["symbol"]
            and "4find" in source["symbol"], "RocksDB object")
    fde = row["fde"]
    delta, n = struct.unpack("<ii", read(image, fde+8, 8))
    require((fde+8+delta, n) == (START, 243), "FDE")
    code = read(image, START, n)
    with (packet / "linked-code.bin").open("rb") as f:
        f.seek(row["offset"])
        require(code == f.read(n) and sha256(code).hexdigest() == row["sha256"],
                "raw compiler match")
    print(row["id"], n, row["sha256"], source["symbol"])
    for p in (92, 175):
        require([p, 4, "memcmp", 0x63f0aa0, -4] in source["fields"] and
                START+p+4+struct.unpack_from("<i", code, p)[0] == 0x63f0aa0, "memcmp")
    text = subprocess.check_output(["objdump", "-dw", "-M", "intel",
                                     "--start-address="+hex(START),
                                     "--stop-address="+hex(START+n), target], text=True)
    lines = [s for s in text.splitlines() if "\t" in s]
    require(b"".join(bytes.fromhex(s.split("\t")[1]) for s in lines) == code, "raw instructions")
    for line in lines:
        address, raw, asm = line.split("\t")[:3]
        if 0x5d4ec6a <= int(address.strip()[:-1], 16) <= 0x5d4ed14:
            print(address, raw, asm.split(" <", 1)[0].rstrip())

    compare = runpy.run_path(str(ROOT / "tools/tree_find_115.py"))["string_compare"]
    limits = (0, 1, 2, 3, 2**31-1, 2**31, 2**31+1, SIGN-1, SIGN, SIGN+1,
              MASK-2**31, MASK-2**31+1, MASK-2, MASK-1, MASK)
    checks = raw_negatives = signed_negatives = low_negatives = 0
    for left in limits:
        for right in limits:
            if min(left, right) > 3:
                continue
            d = (left-right) & MASK
            result = compare(b"abc", left, b"abc", right)
            negative = result < 0
            require(negative == negative_walk(d) == negative_recheck(d), "signed branches")
            raw_negatives += negative != (left < right)
            signed_negatives += negative != cmp_flags(left, right)[0]
            low_negatives += negative != bool(d & 0x80000000)
            checks += 1
    require(min(raw_negatives, signed_negatives, low_negatives) > 0, "negative controls")
    print("tied-prefix pairs", checks, "branches", checks*2)
    print("wrong unsigned, original signed flags, low dword alone",
          raw_negatives, signed_negatives, low_negatives)


if __name__ == "__main__":
    main()
