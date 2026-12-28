"""RE-010 #3914: rebuild the node #115 block-start sibling 0x5483f50 (step_block with a tip store) twice from one probe,
compare bytes and check every relocation destination on both sides. Never runs either ELF. Adapted from
RE-010-node115-begin-block-identity/verify.py; only the function table and its destinations differ."""
import argparse
import bisect
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile


MANIFEST_EXTERNAL = frozenset({'../../../src/l1-shared/tests/block_start_115.rs', '../../../src/l1-shared/src/block_start.rs'})


def manifest_entries(text, external=frozenset()):
    """Parse MANIFEST.sha256 lines into {name: digest}, refusing a
    duplicate name, a malformed line, or a name escaping the packet
    other than an explicitly pinned external entry."""
    entries = {}
    for line in text.splitlines():
        if not line.strip() or line.strip().startswith('#'):
            continue
        digest, sep, name = line.partition('  ')
        if not sep or len(digest) != 64 or not name:
            raise ValueError(f'malformed MANIFEST line: {line!r}')
        if (name.startswith('/') or '..' in name.split('/')) and name not in external:
            raise ValueError(f'MANIFEST name escapes the packet: {name!r}')
        if name in entries:
            raise ValueError(f'duplicate MANIFEST entry: {name!r}')
        entries[name] = digest
    return entries


def check_manifest():
    from hashlib import sha256
    here = Path(__file__).resolve().parent
    entries = manifest_entries((here / 'MANIFEST.sha256').read_text(),
                               MANIFEST_EXTERNAL)
    files = {p.relative_to(here).as_posix() for p in here.rglob('*')
             if p.is_file() and p.name != 'MANIFEST.sha256'
             and '__pycache__' not in p.parts}
    if set(entries) - MANIFEST_EXTERNAL != files:
        raise ValueError('manifest packet files')
    if set(entries) & MANIFEST_EXTERNAL != MANIFEST_EXTERNAL:
        raise ValueError('manifest external files')
    for name, digest in entries.items():
        if sha256((here / name).resolve().read_bytes()).hexdigest() != digest:
            raise ValueError(f'manifest hash {name}')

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
PROBE = "begin_block_probe"
FUNCTIONS = {"step_block2": (0x5483f50, 0x5484663, "11step_block217h")}
# Target destination -> (kind, target meaning, probe symbol part).
#   same: direct call, callee bytes equal outside relocation fields.  opaque: call boundary only.
#   got: slot of a local function or static, pinned by slot address.  import: slot of a dynamic symbol.
DESTINATIONS = {
    0x5c842e0: ("same", None, "8Timespec3now"), 0x5c84210: ("same", None, "12sub_timespec"),
    0x26d4660: ("opaque", None, "14or_insert_with"), 0x51eaff0: ("opaque", None, "14or_insert_with"),
    0x2bdf8f0: ("opaque", None, "closure"), 0x54b66b0: ("opaque", None, "closure"),
    0x5b30f30: ("opaque", None, "from_iter_in_place"), 0x63f0a50: ("plt", None, None),
    0x54a9c70: ("opaque", None, "closure"), 0x5b2f290: ("opaque", None, "from_iter_in_place"),
    0x64e0168: ("got", 0x64efc58, "4base3MAP"), 0x64df480: ("got", None, "9je_malloc"),
    0x64df4a0: ("got", None, "11je_sdallocx"), 0x64df498: ("got", None, "12handle_error"),
    0x64df9f0: ("got", None, "4Once4call"), 0x64e01f8: ("got", None, "9lock_slow"),
    0x64e0f38: ("got", None, "11unlock_slow"), 0x64e1010: ("got", 0x1547530, "4base6record"),
    0x64df730: ("got", None, "9panicking5panic"), 0x64df4c0: ("got", None, "16panic_in_cleanup"),
    0x64e4f00: ("got", None, "4base3due"), 0x64df508: ("import", "memcpy", None),
    0x64dfb50: ("import", "memcmp", None),
    0x453520: ("bytes", struct.pack("<2d", 0.05, 0.05), None),
    0x451210: ("bytes", struct.pack("<4I", 0x43300000, 0x45300000, 0, 0), None),
    0x450170: ("bytes", struct.pack("<2d", 2.0 ** 52, 2.0 ** 84), None),
    0x459010: ("bytes", struct.pack("<d", float("inf")), None), 0x458d50: ("bytes", struct.pack("<d", 1e9), None),
    0x60e193: ("bytes", b"begin_block", None), 0x929dad: ("bytes", b"begin_block", None),
    0x7db393: ("bytes", b"explicit panic", None),
    0x644da58: ("vtable", (8, 8), None), 0x64aa6d8: ("vtable", (8, 8), None),
    0x644da18: ("location", None, None), 0x64aa6c0: ("location", None, None),
    0x644db50: ("location", ("base/src/bucket_guard.rs", 118, 21), None),
    0x64aa860: ("location", ("base/src/bucket_guard.rs", 118, 21), None),
    0x6492ef0: ("location", ("l1/src/simulate_panic.rs",), None),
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
    return Elf((path / "release" / PROBE).read_bytes(), True)


def main():
    check_manifest()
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
            if place:
                r["location"] = place
        masked = {r["offset"] + i for r in rows for i in range(4)}
        for off in [o for o in range(0, len(want), 61) if o not in masked]:
            bad = bytearray(want)
            bad[off] ^= 1
            require(not compare(body, bad, rows)["relocation_qualified"], "missed mutation")
            rejected += 1
        functions[name] = dict(fde=target.fdes[start], body_offset=len(blob), relocations=rows, comparison=result,
                               target_body_sha256=digest(want), source_body_sha256=digest(body))
        blob += body
    report = dict(target_sha256=SHA, cargo=CARGO + LINK, builds=2, rejected_mutations=rejected, functions=functions,
                  rustc=subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip())
    for name, value in [("records.json", (json.dumps(report, indent=1) + "\n").encode()), ("body.bin", blob)]:
        path = HERE / name
        if args.write:
            path.write_bytes(value)
        require(path.read_bytes() == value, "drift in " + name)
    total = [f["comparison"] for f in functions.values()]
    print(json.dumps([len(total)] + [sum(c[k] for c in total) for k in
                                     ("bytes", "equal_non_relocation_bytes", "non_relocation_bytes")]))


if __name__ == "__main__":
    main()
