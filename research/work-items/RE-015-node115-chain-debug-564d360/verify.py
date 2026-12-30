"""Compare the derived Debug of the Chain name enum with node 115 0x564d360 (44 B). Issue 3909.

  python3 verify.py            check ours.bin and records.json against the node
  python3 verify.py --build    rebuild the RE-008 harness bin two with --emit-relocs and rewrite both files

Only cargo and rustc run. The node is read as data and never executed.
"""
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402

NODE_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x564D360, 0x564D38C
NAMES = ["Local", "Sandbox", "Testnet", "Mainnet"]
HARNESS = ROOT / "research/work-items/RE-008-node115-chainname-debug-forwarders/harness"
SYMBOL = "ChainName$u20$as$u20$core..fmt..Debug"


def _strict_object_pairs_218_2334(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def sha(b):
    return hashlib.sha256(b).hexdigest()


class Elf:
    def __init__(self, data):
        self.d = data
        self.s = sections(data)
        self.rel = {}
        for s in self.s:
            if s["name"] == ".rela.dyn":
                for o in range(s["offset"], s["offset"] + s["size"], 24):
                    slot, info, add = struct.unpack_from("<QQq", data, o)
                    if info & 0xFFFFFFFF == 8:
                        self.rel[slot] = add

    def off(self, va):
        return next(va - s["address"] + s["offset"] for s in self.s
                    if s["address"] and s["name"] not in (".bss", ".tbss") and s["address"] <= va < s["address"] + s["size"])

    def read(self, va, n):
        return self.d[self.off(va):self.off(va) + n]

    def names(self, body, va):
        """Strings selected through the length table (lea at +6) and the pointer table (lea at +17)."""
        at = []
        for p in (6, 17):
            assert body[p:p + 3] == bytes.fromhex("488d0d")
            at.append(va + p + 7 + struct.unpack_from("<i", body, p + 3)[0])
        out = []
        for i in range(4):
            n = struct.unpack("<Q", self.read(at[0] + 8 * i, 8))[0]
            out.append(self.read(self.rel[at[1] + 8 * i], n).decode())
        return {"length_table": hex(at[0]), "pointer_table": hex(at[1]), "names": out}


def build():
    tmp = Path(tempfile.mkdtemp())
    try:
        shutil.copytree(HARNESS, tmp / "h", ignore=shutil.ignore_patterns("target"))
        env = dict(os.environ, CARGO_TARGET_DIR=str(tmp / "t"), RUSTFLAGS="-C link-arg=-Wl,--emit-relocs",
                   CARGO_PROFILE_RELEASE_STRIP="none")
        subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "-q", "--bin", "two"],
                       cwd=tmp / "h", env=env, check=True)
        e = Elf((tmp / "t/release/two").read_bytes())
    finally:
        shutil.rmtree(tmp)
    sym = next(s for s in e.s if s["name"] == ".symtab")
    st = next(s for s in e.s if s["name"] == ".strtab")
    syms = []
    for o in range(sym["offset"], sym["offset"] + sym["size"], 24):
        nm, info, _, shn, val, size = struct.unpack_from("<IBBHQQ", e.d, o)
        a = st["offset"] + nm
        syms.append((e.d[a:e.d.index(0, a)].decode(), info & 15, val, size))
    hits = [s for s in syms if SYMBOL in s[0] and s[1] == 2 and not s[0].startswith("_ZN42_")]
    assert len(hits) == 1, hits
    name, _, va, size = hits[0]
    rela = next(s for s in e.s if s["name"] == ".rela.text")
    rows = []
    for o in range(rela["offset"], rela["offset"] + rela["size"], 24):
        at, info, add = struct.unpack_from("<QQq", e.d, o)
        if va <= at < va + size:
            rows.append({"offset": at - va, "width": 4, "kind": info & 0xFFFFFFFF, "addend": add})
    return name, e.read(va, size), sorted(rows, key=lambda r: r["offset"]), e.names(e.read(va, size), va)


def compute(symbol, ours, relocs, ours_tables):
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    if sha(data) != NODE_SHA:
        sys.exit("node 115 digest mismatch")
    node = Elf(data)
    if (START, END) not in {(f["start"], f["end"]) for f in fde_extents(data)[1]}:
        sys.exit("not a complete FDE")
    body = node.read(START, END - START)
    if len(body) != len(ours):
        sys.exit("length mismatch")
    masked = {r["offset"] + k for r in relocs for k in range(r["width"])}
    diff = [i for i in range(len(body)) if body[i] != ours[i]]
    tables = node.names(body, START)
    out = {"target_sha256": NODE_SHA, "start": hex(START), "end": hex(END), "bytes": len(body),
           "node_sha256": sha(body), "ours_sha256": sha(ours), "ours_symbol": symbol, "relocations": relocs,
           "raw_equal_bytes": len(body) - len(diff),
           "differences_outside_relocations": [i for i in diff if i not in masked],
           "node_tables": tables, "ours_names": ours_tables["names"]}
    if out["differences_outside_relocations"] or tables["names"] != NAMES or ours_tables["names"] != NAMES:
        sys.exit("comparison failed: " + json.dumps(out))
    return out


def main():
    if "--build" in sys.argv:
        symbol, ours, relocs, tables = build()
        out = compute(symbol, ours, relocs, tables)
        (HERE / "ours.bin").write_bytes(ours)
        (HERE / "records.json").write_text(json.dumps(out, indent=1) + "\n")
    rec = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_218_2334)
    out = compute(rec["ours_symbol"], (HERE / "ours.bin").read_bytes(), rec["relocations"], {"names": rec["ours_names"]})
    if out != rec:
        sys.exit("records.json mismatch")
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
