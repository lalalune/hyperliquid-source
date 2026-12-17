"""Check node #115's record-fill caller, helper and callee statically."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import runpy
import struct
import subprocess


ROOT = Path(__file__).resolve().parents[3]
NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CALLER, FILL, MAXIMUM = 0x5F95B80, 0x5F6EB50, 0x5D8D0C0


def require(ok, what):
    if not ok:
        raise ValueError(what)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    root = parser.parse_args().root
    base = root / "research/work-items"
    target = root / "artifacts/node/115/hl-node"
    image = target.read_bytes()
    require(sha256(image).hexdigest() == NODE, "target")
    print("node115", NODE)
    read = runpy.run_path(str(base / "RE-001-node115-l1map-pairs/rebuild.py"))["read_va"]
    groups = {}
    for key in ("source-link", "text-tail"):
        packet = base / ("RE-002-node115-rocksdb-snappy-" + key)
        report = json.loads((packet / "linked-comparison.json").read_bytes())
        require(report["target_sha256"] == NODE, "report")
        for row in report["records"]:
            if row["start"] in (CALLER, FILL, MAXIMUM):
                with (packet / "linked-code.bin").open("rb") as f:
                    f.seek(row["offset"])
                    code = f.read(row["end"] - row["start"])
                require(row["start"] not in groups, "duplicate FDE")
                groups[row["start"]] = (row, code)

    for start, n, method in ((CALLER, 12557, "21ProcessManifestWrites"),
                             (FILL, 70, "19LogAndApplyCFHelper"),
                             (MAXIMUM, 8, "18GetMaxColumnFamily")):
        row, code = groups[start]
        build, = row["builds"]
        require(method in build["symbol"], "RocksDB method")
        fde = row["fde"]
        delta, length = struct.unpack("<ii", read(image, fde+8, 8))
        require((fde+8+delta, length) == (start, n), "function interval")
        require(code == read(image, start, n) and sha256(code).hexdigest() == row["sha256"],
                "raw function")
        require(code != read(image, start+1, n), "shifted code")
        print(hex(start), n, row["id"], row["sha256"], build["symbol"])

    for origin, p, dest in ((CALLER, 388, FILL), (FILL, 57, MAXIMUM)):
        row, code = groups[origin]
        symbol = groups[dest][0]["builds"][0]["symbol"]
        require([p, 4, symbol, dest, -4] in row["builds"][0]["fields"], "named relocation")
        require(code[p-1] == 0xe8, "direct call")
        for change in (0, 8):
            field = struct.pack("<i", dest + change - origin - p - 4)
            require((field == code[p:p+4]) == (change == 0), "call displacement")
        print(hex(origin + p - 1), "calls", hex(dest), "wrong binding rejected")
    for start in (FILL, MAXIMUM):
        code = groups[start][1]
        text = subprocess.check_output(["objdump", "-dw", "-M", "intel",
                                         "--start-address="+hex(start),
                                         "--stop-address="+hex(start+len(code)), target], text=True)
        lines = [line for line in text.splitlines() if "\t" in line]
        require(b"".join(bytes.fromhex(line.split("\t")[1]) for line in lines) == code,
                "disassembly coverage")
        for line in lines:
            print(line.split(" <", 1)[0].rstrip())


if __name__ == "__main__":
    main()
