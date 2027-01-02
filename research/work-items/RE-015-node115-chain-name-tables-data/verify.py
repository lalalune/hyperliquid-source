#!/usr/bin/env python3
"""Data identity of the Chain Debug name tables read by the three constants Debug windows.

  python3 verify.py            check the node tables against records.json (harness side recorded)
  python3 verify.py --rebuild  rebuild the RE-008 harness (rustc 1.95.0) and recompute the harness side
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

def _strict_object_pairs_269_0204(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj

NODE_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
NAMES = ["Local", "Sandbox", "Testnet", "Mainnet"]
HARNESS = ROOT / "research/work-items/RE-008-node115-chainname-debug-forwarders/harness"
SYMBOL = "ChainName$u20$as$u20$core..fmt..Debug"
# (reader FDE start, end): the three registered constants Debug windows
READERS = [(0x564D360, 0x564D38C), (0x57D15B0, 0x57D15DF), (0x14C2880, 0x14C28AF)]
ENTRIES = 4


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
                    self.rel[slot] = (info & 0xFFFFFFFF, add)

    def sec(self, va):
        return next(s for s in self.s if s["address"] and s["name"] not in (".bss", ".tbss")
                    and s["address"] <= va < s["address"] + s["size"])

    def read(self, va, n):
        s = self.sec(va)
        o = va - s["address"] + s["offset"]
        return self.d[o:o + n]

    def tables(self, va, body):
        """Length table (first rip-relative lea) and pointer table (second), found through the code."""
        leas = []
        for p in range(len(body) - 7):
            if body[p] in (0x48, 0x4C) and body[p + 1] == 0x8D and body[p + 2] & 0xC7 == 0x05:
                leas.append(va + p + 7 + struct.unpack_from("<i", body, p + 3)[0])
        assert len(leas) == 2, [hex(x) for x in leas]
        lt, pt = leas
        lraw = self.read(lt, 8 * ENTRIES)
        praw = self.read(pt, 8 * ENTRIES)
        lens = list(struct.unpack("<4Q", lraw))
        slots = []
        for i in range(ENTRIES):
            kind, add = self.rel[pt + 8 * i]
            slots.append({"kind": kind, "text": self.read(add, lens[i]).decode()})
        return {"length_table": hex(lt), "length_section": self.sec(lt)["name"], "length_bytes": lraw.hex(),
                "pointer_table": hex(pt), "pointer_section": self.sec(pt)["name"],
                "pointer_file_bytes": praw.hex(), "slots": slots}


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
    hits = []
    for o in range(sym["offset"], sym["offset"] + sym["size"], 24):
        nm, info, _, shn, val, size = struct.unpack_from("<IBBHQQ", e.d, o)
        a = st["offset"] + nm
        name = e.d[a:e.d.index(0, a)].decode()
        if SYMBOL in name and info & 15 == 2 and not name.startswith("_ZN42_"):
            hits.append((name, val, size))
    assert len(hits) == 1, hits
    name, va, size = hits[0]
    return {"symbol": name, "tables": e.tables(va, e.read(va, size))}


def compare(n, h):
    """Classify the 64 table bytes of one node copy against the harness copy."""
    raw_len = sum(a == b for a, b in zip(bytes.fromhex(n["length_bytes"]), bytes.fromhex(h["length_bytes"])))
    raw_ptr = sum(a == b for a, b in zip(bytes.fromhex(n["pointer_file_bytes"]), bytes.fromhex(h["pointer_file_bytes"])))
    reloc_eq = sum(a == b for a, b in zip(n["slots"], h["slots"]))
    return {"length_raw_equal": raw_len, "pointer_file_bytes_equal": raw_ptr, "relocated_slots_equal": reloc_eq,
            "sections_equal": n["length_section"] == h["length_section"] and n["pointer_section"] == h["pointer_section"]}


def node_side():
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    if sha(data) != NODE_SHA:
        sys.exit("node 115 digest mismatch")
    e = Elf(data)
    fdes = {(f["start"], f["end"]) for f in fde_extents(data)[1]}
    out = []
    for s, t in READERS:
        if (s, t) not in fdes:
            sys.exit(f"{s:#x} is not a complete FDE")
        out.append({"reader": hex(s), **e.tables(s, e.read(s, t - s))})
    return out


def main():
    rec_path = HERE / "records.json"
    if "--rebuild" in sys.argv:
        harness = build()
    else:
        harness = json.loads(rec_path.read_text(), object_pairs_hook=_strict_object_pairs_269_0204)["harness"]
    node = node_side()
    rows = [dict(reader=n["reader"], **compare(n, harness["tables"])) for n in node]
    h = harness["tables"]
    ok = (all(r["length_raw_equal"] == 32 and r["pointer_file_bytes_equal"] == 32 and r["relocated_slots_equal"] == 4
              and r["sections_equal"] for r in rows)
          and all(s["kind"] == 8 for n in node for s in n["slots"]) and all(s["kind"] == 8 for s in h["slots"])
          and [s["text"] for s in h["slots"]] == NAMES
          and len({n["length_table"] for n in node}) == 1 and len({n["pointer_table"] for n in node}) == 3)
    out = {"target_sha256": NODE_SHA, "harness": harness, "node": node, "comparison": rows, "ok": ok}
    if "--rebuild" in sys.argv:
        rec_path.write_text(json.dumps(out, indent=2) + "\n")
    else:
        old = json.loads(rec_path.read_text(), object_pairs_hook=_strict_object_pairs_269_0204)
        if old != out:
            sys.exit("records.json differs from the recomputed result")
    print(json.dumps(rows, indent=1))
    print("OK" if ok else "MISMATCH")
    if not ok:
        sys.exit(1)


if __name__ == "__main__":
    main()
