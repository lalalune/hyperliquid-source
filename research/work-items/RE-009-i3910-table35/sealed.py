"""Use the #115 unwind index, withholding all six EVM table functions at once."""
from collections import defaultdict
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import json
import re
import struct
import sys

HERE = Path(__file__).resolve().parent
WI = Path("research/work-items").resolve()
M = WI / "RE-015-node115-evm-db-table-helpers"
READ = WI / "RE-015-node115-evm-db-table-reads"
sys.path.insert(0, str(WI / "RE-009-i3910-commit-placement"))
import witness
from witness import Target, compare, only, require, sha, SHA

spec = spec_from_file_location("table_verify", M / "verify.py")
harness = module_from_spec(spec)
spec.loader.exec_module(harness)
STARTS = (0x3d47d20, 0x3d47ec0, 0x3d48020, 0x3d48180, 0x3d48330, 0x3d484f0)
LOW, HIGH = STARTS[0], 0x3d48680


class Six(witness.Blind):
    def __init__(self, fill=0xcc):
        self.sealed = False
        Target.__init__(self)
        require(SHA == harness.NODE_SHA, "target pin")
        require(tuple(sorted(a for a in self.fdes if LOW <= a < HIGH)) == STARTS, "covered starts")
        s = self.section(LOW)
        self.pos = s["offset"] + LOW - s["address"]
        self.saved = self.read(LOW, HIGH-LOW)
        data = bytearray(self.data)
        self.frames, self.covered = {}, {}
        data[self.pos:self.pos+len(self.saved)] = bytes([fill]) * len(self.saved)
        for a in STARTS:
            f = self.fdes.pop(a)
            self.frames[a] = f
            pos = f["fde"]
            n = struct.unpack_from("<I", data, pos)[0]+4
            self.covered[pos] = bytes(data[pos:pos+n])
            data[pos:pos+n] = bytes([fill])*n
        self.data = bytes(data)
        self.sealed = True
        self.lengths = defaultdict(list)
        self.proof = {}
        for a, f in self.fdes.items():
            if not LOW <= a < HIGH:
                self.lengths[f["end"]-a].append(a)
        for a in STARTS:
            for va in (a, self.frames[a]["end"]-1):
                try:
                    self.read(va, 1)
                except ValueError as exc:
                    require(str(exc) == "withheld table functions", "unrelated read error")
                else:
                    raise ValueError("unsealed text")

    def read(self, addr, size):
        if self.sealed:
            require(addr >= HIGH or addr + size <= LOW, "withheld table functions")
        return Target.read(self, addr, size)

    def unseal(self):
        data = bytearray(self.data)
        for pos, value in self.covered.items():
            data[pos:pos+len(value)] = value
        self.fdes.update(self.frames)
        self.data = bytes(data)
        super().unseal()

    def raw_hits(self, shape):
        require(self.sealed, "unsealed scan")
        return sorted(a for a in self.lengths[shape["size"]]
                      if sha(harness.masked(self.body(a), a)) == shape["masked_sha256"])


def compiler(folder=M):
    rows = json.loads((folder / "ours.json").read_bytes())
    data = (folder / "ours.bin").read_bytes()
    for r in rows:
        pos = r["offset"]
        r["body"] = data[pos:pos+r["size"]]
        require(sha(r["body"]) == r["sha256"], "compiler body")
    return rows
