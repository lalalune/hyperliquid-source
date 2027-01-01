"""RE-010 issue 3914: rebuild the std Vec::retain_mut instance 0x3d97260 that node 115 uses for the agent-prune pass
twice from one probe, compare bytes and check every relocation destination on both sides; pin the residue of its
first-party closure 0x3da7d60 (PARTIAL, instruction level). Never runs either ELF."""
import argparse
import bisect
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, digest, require
require = (lambda ok, message, _r=require: _r(bool(ok), message))  # noqa: E731; byte_progress.require takes an exact bool since bad2042874
from elf_index import sections
from fde_extents import eh_frame_records

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
# --emit-relocs keeps the linker's relocation records in the probe ELF; it does not change code.
CARGO = ["cargo", "+1.95.0", "rustc", "--offline", "--locked", "--release"]
LINK = ["--", "-Clink-arg=-Wl,--emit-relocs"]
PROBE = "agent_prune_probe"
FUNCTIONS = {"retain_mut": (0x3d97260, 0x3d973ce, "10retain_mut17h")}
CLOSURE = (0x3da7d60, 0x3da8138, "retain_in_order28_")
# Target destination -> (kind, target meaning, probe symbol part).
DESTINATIONS = {
    0x3da7d60: ("opaque", None, "retain_in_order28_"),
    0x3d83c80: ("same", None, "Bucket"),
    0x64df4a0: ("got", None, "11je_sdallocx"),
    0x64df568: ("import", "memmove", None),
    0x63f0a50: ("plt", None, None),
}
EXPECTED_CLOSURE = None


class Elf:
    def __init__(self, data, symbols):
        self.data, self.secs = data, sections(data)
        names = self.table(".dynstr")
        syms = [names[n:names.index(0, n)].decode() for n, *_ in struct.iter_unpack("<IBBHQQ", self.table(".dynsym"))]
        self.got = {}
        for va, info, val in struct.iter_unpack("<QQq", self.table(".rela.dyn")):
            if info & 0xffffffff in (6, 8):
                self.got[va] = val if info & 0xffffffff == 8 else syms[info >> 32]
        self.size, self.names, self.fdes = {}, {}, {}
        if symbols:
            names = self.table(".strtab")
            for n, info, _, _, va, size in struct.iter_unpack("<IBBHQQ", self.table(".symtab")):
                if info & 0xf in (1, 2) and size:
                    self.size[va] = size
                    self.names.setdefault(va, []).append(names[n:names.index(0, n)].decode())
            self.rela = sorted((va, info & 0xffffffff, add) for va, info, add in
                               struct.iter_unpack("<QQq", self.table(".rela.text")) if info & 0xffffffff)
        else:
            self.fdes = {r["start"]: r for r in eh_frame_records(data, self.secs)[1]}
            self.size = {a: r["end"] - a for a, r in self.fdes.items()}

    def table(self, name):
        s, = [s for s in self.secs if s["name"] == name]
        return self.data[s["offset"]:s["offset"] + s["size"]]

    def read(self, va, n):
        s = [s for s in self.secs if s["address"] and s["address"] <= va and va + n <= s["address"] + s["size"]
             and s["type"] != 8]
        require(s, "unmapped 0x%x" % va)
        return self.data[va - s[0]["address"] + s[0]["offset"]:][:n]

    def body(self, va):
        return self.read(va, self.size[va])

    def rows(self, va):
        lo = bisect.bisect_left(self.rela, (va, 0, -1 << 63))
        hi = bisect.bisect_left(self.rela, (va + self.size[va], 0, -1 << 63))
        # Every field here ends its instruction, so the destination is field end + displacement.
        return [dict(offset=a - va, width=4, type=t, addend=-4) for a, t, _ in self.rela[lo:hi]]

    def in_plt(self, va):
        return any(s["address"] <= va < s["address"] + s["size"] for s in self.secs if s["name"] in (".plt", ".plt.sec"))

    def location(self, va):
        size, line, column = struct.unpack("<QII", self.read(va + 8, 16))
        return self.read(self.got[va], size).decode(), line, column


def check(target, td, probe, pd, offset):
    """One field: the target destination must be listed, and the probe must reach the same thing."""
    require(td in DESTINATIONS, "unlisted destination 0x%x" % td)
    kind, meaning, part = DESTINATIONS[td]
    what = "field +0x%x %s" % (offset, kind)
    named = lambda va: any(part in n for n in probe.names.get(va, []))
    if kind in ("same", "opaque"):
        require(named(pd) and td in target.size, what)
        if kind == "same":
            require(target.size[td] == probe.size[pd], what + " size")
            require(compare(probe.body(pd), target.body(td), probe.rows(pd))["relocation_qualified"], what + " bytes")
    elif kind == "plt":
        require(target.in_plt(td) and probe.in_plt(pd), what)
    elif kind == "got":
        require(isinstance(target.got[td], int) and meaning in (None, target.got[td]), what + " target")
        require(named(probe.got[pd]), what + " probe")
    elif kind == "import":
        require(target.got[td] == meaning and probe.got[pd] == meaning, what)
    elif kind == "bytes":
        require(target.read(td, len(meaning)) == meaning == probe.read(pd, len(meaning)), what)
    elif kind == "vtable":
        for elf, va in ((target, td), (probe, pd)):
            require(struct.unpack("<QQ", elf.read(va + 8, 16)) == meaning, what)
    else:
        place = target.location(td)
        require(probe.location(pd)[0].endswith(".rs") and place[0].endswith(".rs"), what)
        if meaning:
            require(place[0].endswith(meaning[0]) and place[1:][:len(meaning) - 1] == meaning[1:], what + " source")
        return kind, list(place)
    return kind, None


def build(path):
    subprocess.run(CARGO + ["--manifest-path", str(HERE / "probe/Cargo.toml"), "--target-dir", str(path)] + LINK,
                   check=True, capture_output=True)
    ran = subprocess.run([str(path / "release" / PROBE)], check=True, capture_output=True, text=True).stdout
    require(ran.strip() == "ok", "probe behavior check failed")
    return Elf((path / "release" / PROBE).read_bytes(), True)


def normalized(body, va):
    """Instruction text with call/jump targets and rip displacements removed (closure residue only)."""
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    out = []
    for i in md.disasm(body, va):
        if i.mnemonic in ("nop", "int3") or i.mnemonic.startswith("data16"):
            continue
        ops = i.op_str
        if i.mnemonic == "call" or i.mnemonic.startswith("j"):
            ops = "X"
        ops = re.sub(r"\[rip [+-] 0x[0-9a-f]+\]", "[rip]", ops)
        out.append((i.mnemonic + " " + ops).strip())
    return out


def residue(a, b):
    import difflib
    sm = difflib.SequenceMatcher(None, a, b, autojunk=False)
    same = sum(m.size for m in sm.get_matching_blocks())
    return dict(target_instructions=len(a), rebuild_instructions=len(b), matched_in_order=same)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(data) == SHA, "wrong target")
    target = Elf(data, False)
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        probe, again = build(Path(tmp) / "first"), build(Path(tmp) / "second")
    require(probe.table(".text") == again.table(".text"), "build drift")
    functions, blob, rejected = {}, b"", 0
    for name, (start, end, part) in FUNCTIONS.items():
        require(target.fdes[start]["end"] == end, "FDE changed")
        va, = [v for v, names in probe.names.items() if any(part in n and "closure" not in n for n in names)]
        body, want, rows = probe.body(va), target.body(start), probe.rows(va)
        result = compare(body, want, rows)
        require(result["relocation_qualified"], "non-relocation difference in " + name)
        for r in rows:
            o = r["offset"]
            td = start + o + 4 + struct.unpack_from("<i", want, o)[0]
            pd = va + o + 4 + struct.unpack_from("<i", body, o)[0]
            r["destination"], place = check(target, td, probe, pd, o)
            r["target_va"] = hex(td)
        masked = {r["offset"] + i for r in rows for i in range(4)}
        for off in [o for o in range(0, len(want), 7) if o not in masked]:
            bad = bytearray(want)
            bad[off] ^= 1
            require(not compare(body, bad, rows)["relocation_qualified"], "missed mutation")
            rejected += 1
        functions[name] = dict(fde=target.fdes[start], body_offset=len(blob), relocations=rows, comparison=result,
                               target_body_sha256=digest(want), source_body_sha256=digest(body))
        blob += body
    start, end, part = CLOSURE
    require(target.fdes[start]["end"] == end, "closure FDE changed")
    va, = [v for v, names in probe.names.items() if any(part in n for n in names)]
    closure = dict(target_bytes=end - start, rebuild_bytes=probe.size[va],
                   **residue(normalized(target.body(start), start), normalized(probe.body(va), va)))
    report = dict(target_sha256=SHA, cargo=CARGO + LINK, builds=2, rejected_mutations=rejected, functions=functions,
                  closure_partial=closure,
                  rustc=subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip())
    for name, value in [("records.json", (json.dumps(report, indent=1, sort_keys=True) + "\n").encode()), ("body.bin", blob)]:
        path = HERE / name
        if args.write:
            path.write_bytes(value)
        require(path.read_bytes() == value, "drift in " + name)
    total = [f["comparison"] for f in functions.values()]
    print(json.dumps([len(total)] + [sum(c[k] for c in total) for k in
                                     ("bytes", "equal_non_relocation_bytes", "non_relocation_bytes")], sort_keys=True))
    print(json.dumps(closure, sort_keys=True))


if __name__ == "__main__":
    main()
