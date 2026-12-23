"""RE-010 issue 3914: rebuild the node 115 agent-link collection pass 0x3d973d0 (Vec::retain_mut over agent_to_user
with the first-party closure inlined) twice from one probe, compare bytes and check every relocation destination on
both sides. Never runs the node ELF."""
import argparse
import bisect
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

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
PROBE = "agent_links_probe"
FUNCTIONS = {"links": (0x3d973d0, 0x3d97647, "10retain_mut17h")}
# Target destination -> (kind, target meaning, probe symbol part).
DESTINATIONS = {
    0x4716520: ("opaque", None, "8index_of17h"),
    0x3900b00: ("opaque", None, "BTreeMap"),
    0x64dfb50: ("import", "memcmp", None),
}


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


# Both relinks were observed with Rust 1.95.0. Only displacements
# differ. All four destinations of each actual build must pass
# check() on the actual linked image before the archive comparison.
ARCHIVE = "14616eb3380bbc5d58f85e50920e5ee77f487bd8883ea312d2f49599c77b1a14"
RELINKS = {
    "7904ce2821d7de5846a56182513a37fea43d6c05e0d69a7dbd9491d97bcb8b90",
    "ec67b1e998f96474984b4034b2204d95c9d31540b353537cb71dcaf00ab053d6",
}


# Fresh links carry symbol and relocation evidence. A bare body still needs an
# exact archived hash. The two opaque helpers are identified on the probe
# side only, without claiming either helper matches its node counterpart.
# rustc inlines VacantEntry insertion into the probe's BTreeMap insert or not
# depending on crate hashes, which follow the checkout path, so it has two layouts.
HELPERS = {
    116: ("_ZN17agent_links_probe8index_of", [
        (123, [(97, 4), (111, 4)],
         "04abc685c0b72c17a976c4b2d242c6388845f08c12d38238822ab14426ad1e4a")]),
    590: ("_ZN5alloc11collections5btree3map25BTreeMap$LT$K$C$V$C$A$GT$6insert", [
        (335, [(44, 9), (304, 4)],
         "8cdfa748ff63e40c25a588dc2b88cdfcac533f39af1adeb09a05c8ac670cd9aa"),
        (592, [(43, 9), (403, 4), (424, 9), (563, 9), (570, 2), (577, 2), (588, 9)],
         "d8d88d66c040affe8b64684c431df6554744af73b3d53b96bfac270c31907bae")]),
}


def check_helper(off, name, body, fields):
    stem, layouts = HELPERS[off]
    require(re.fullmatch(re.escape(stem) + r"17h[0-9a-f]{16}E", name), "wrong linked helper")
    match = [want for size, expected, want in layouts if len(body) == size and fields == expected]
    require(len(match) == 1, "changed helper layout")
    fixed = bytearray(body)
    for pos, _ in fields:
        fixed[pos:pos + 4] = bytes(4)
    require(digest(fixed) == match[0], "changed helper instructions")


def check_linked_body(body, va, refs, symbols, imports, read, rows):
    require(len(body) == 631, "wrong linked extent")
    require([(o, k, a) for o, k, a, _, _ in refs] ==
            [(116, 4, -4), (211, 9, -4), (387, 9, -4), (590, 4, -4)], "wrong ELF references")
    slots = [addr for addr, name in imports.items() if name == "memcmp"]
    for off, _, _, name, value in refs:
        dest = va + off + 4 + struct.unpack_from("<i", body, off)[0]
        if off in HELPERS:
            require(value == dest and symbols.get(dest) == [name], "misdirected helper")
            check_helper(off, name, read(dest), [(r["offset"], r["type"]) for r in rows(dest)])
        else:
            require(name == "memcmp" and value == 0 and slots == [dest], "wrong memcmp import")


def check_fresh(probe, va, body):
    require(probe.body(va) == body, "not the measured probe body")
    names = probe.table(".strtab")
    syms = list(struct.iter_unpack("<IBBHQQ", probe.table(".symtab")))
    refs = []
    for field, info, addend in struct.iter_unpack("<QQq", probe.table(".rela.text")):
        if va <= field < va + len(body):
            pos, _, _, _, value, _ = syms[info >> 32]
            refs.append((field - va, info & 0xffffffff, addend,
                         names[pos:names.index(0, pos)].decode(), value))
    check_linked_body(body, va, sorted(refs), probe.names, probe.got, probe.body, probe.rows)


def check_replay(report, body, builds=None):
    archived = (HERE / "body.bin").read_bytes()
    require(digest(archived) == ARCHIVE, "archived body drift")
    record = (HERE / "records.json").read_bytes()
    require(digest(record) == "a09fb7eaada8365658c41fe97cf9890b52d8b904212ebab2bef56eec81e10d48",
            "archived report drift")
    expected = json.loads(record)
    row = expected["functions"]["links"]
    require(row["source_body_sha256"] == ARCHIVE, "archived source digest")
    if body != archived:
        if builds is None:
            require(digest(body) in RELINKS, "unknown linked layout")
        else:
            probe, again, va, want = builds
            check_fresh(probe, va, body)
            check_fresh(again, va, body)
            require(digest(want) == row["target_body_sha256"], "wrong native body")
            require(row["comparison"] == compare(archived, want, row["relocations"]),
                    "archived comparison drift")
            row["comparison"] = compare(body, want, row["relocations"])
        require(compare(body, archived, row["relocations"])["relocation_qualified"], "unmasked drift")
        row["source_body_sha256"] = digest(body)
    require((json.dumps(report, indent=1) + "\n").encode() ==
            (json.dumps(expected, indent=1) + "\n").encode(), "drift in records.json")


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
        want = target.body(start)
        candidates = [v for v, names in probe.names.items() if any(part in n and "closure" not in n for n in names)]
        hits = [v for v in candidates if probe.size[v] == len(want)
                and compare(probe.body(v), want, probe.rows(v))["relocation_qualified"]]
        # The probe has several retain_mut instances (legacy mangling hides the closure type); exactly one may match.
        require(len(hits) == 1, "%d matching instances of %d" % (len(hits), len(candidates)))
        va, = hits
        body, rows = probe.body(va), probe.rows(va)
        result = compare(body, want, rows)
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
    report = dict(target_sha256=SHA, cargo=CARGO + LINK, builds=2, rejected_mutations=rejected, functions=functions,
                  rustc=subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip())
    # Replaying a second layout must never replace the original evidence.
    check_replay(report, blob, (probe, again, va, want))
    if args.write:
        require(digest(blob) == ARCHIVE, "cannot replace archive with a different layout")
        (HERE / "records.json").write_bytes((json.dumps(report, indent=1) + "\n").encode())
        (HERE / "body.bin").write_bytes(blob)
    total = [f["comparison"] for f in functions.values()]
    print(json.dumps([len(total)] + [sum(c[k] for c in total) for k in
                                     ("bytes", "equal_non_relocation_bytes", "non_relocation_bytes")]))


if __name__ == "__main__":
    main()
