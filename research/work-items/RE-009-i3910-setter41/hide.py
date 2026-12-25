"""Construct a byte view using neighboring FDE records, before placement."""
import struct
from pathlib import Path

from collect import check, raw, sha, u

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
B = 0x5223620
START = {"lower_selector": 0x245ff70, "scan": 0x391def0, "upper_selector": B}
CONTROL = (0x2461080, 0x3920030, 0x523d060)


class Masked(u.Image):
    def __init__(self, model, fill):
        self.data = Path(u.TARGET).read_bytes()
        check(sha(self.data) == SHA == u.SHA256, "Linux node #115")
        self.secs = {s["name"]: s for s in u.sections(self.data)}
        self.fdes, self.plans = {}, {}
        hdr = self.secs[".eh_frame_hdr"]["address"]
        i = self._offset(".eh_frame_hdr", hdr)
        count = struct.unpack_from("<I", self.data, i+8)[0]
        check(self.data[i:i+4] == bytes.fromhex("011b033b") and
              12+8*count == self.secs[".eh_frame_hdr"]["size"], "header")
        hidden = set(START.values())
        holes, prev = {}, 0
        for j in range(12, 12+count*8, 8):
            if prev in hidden:
                holes[prev] = hdr+j
                prev = 0
                continue
            a, f = [hdr+d for d in struct.unpack_from("<ii", self.data, i+j)]
            check(a not in hidden and a not in self.fdes, "hidden entry")
            offset = self._offset(".eh_frame", f)
            delta, n = struct.unpack_from("<iI", self.data, offset+8)
            check(n > 0 and f+8+delta == a, "outside FDE")
            self.fdes[a] = dict(fde=f, start=a, end=a+n)
            prev = (a+n+15) & ~15
        check(set(holes) == hidden, "all three search records")
        fdes = sorted((row["fde"], a) for a, row in self.fdes.items())
        spans = []
        for a in START.values():
            left, before, right, after = next((x, y, z, w) for (x, y), (z, w) in zip(fdes, fdes[1:])
                                             if y < a < w and x+len(self._record_bytes(x)) < z)
            f = left+len(self._record_bytes(left))
            obj = bytearray.fromhex(model["source_frame"])
            table = bytes.fromhex(model["exceptions"])
            check(f+len(obj) == right and obj[8:12] == bytes(4) and obj[16:21] == b"\x04"+bytes(4),
                  "FDE gap")
            ca, cb = [x+4-struct.unpack_from("<I", self._record_bytes(x), 4)[0] for x in (left, right)]
            check(ca == cb, "shared CIE")
            lo, hi = [x+17+struct.unpack_from("<i", self._record_bytes(x), 17)[0] for x in (left, right)]
            lsda = hi-len(table)
            check(lo < lsda and lsda % 4 == 0, "LSDA gap")
            struct.pack_into("<Ii", obj, 4, f+4-ca, a-f-8)
            struct.pack_into("<i", obj, 17, lsda-f-17)
            index = struct.pack("<ii", a-hdr, f-hdr)
            self.plans[a] = dict(neighbors=[before, left, after, right, lo, hi], cie=ca,
                                 fde=[f, obj.hex()], index=[holes[a], index.hex()], lsda=[lsda, table.hex()])
            spans.extend([(".text", a, 1205), (".eh_frame", f, len(obj)),
                          (".eh_frame_hdr", holes[a], 8), (".gcc_except_table", lsda, len(table))])
        # For three control clones, also hide both calls to the duplicated cleanup.
        u32 = model["functions"][str(model["roles"]["u32"]["clone"]["section"])]
        sites = [k for k, typ, _, name in u32["fields"] if typ == 4 and "drop_in_place" in name]
        check(len(sites) == 2 and all(self.fdes[v]["end"] == v+len(raw(u32)) for v in CONTROL), "controls")
        spans.extend((".text", a+off, 4) for a in CONTROL for off in sites)
        masked = bytearray(self.data)
        for sec, va, length in spans:
            k = self._offset(sec, va)
            masked[k:k+length] = bytes([fill])*length
        self.data = bytes(masked)
        self.spans = spans
        self.hidden = hidden
        check(len(spans) == 18, "redaction scope")

    def body(self, start, size):
        check(not any(start+size > b and start < b+1205 for b in self.hidden), "withheld")
        return super().body(start, size)
