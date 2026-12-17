"""RE-010 #3914: rebuild generic map functions of node #115 (targets.txt) twice from one probe, compare bytes and check
every relocation destination, including the bytes of each direct callee. Never runs either ELF."""
import argparse
import bisect
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, digest, require
from elf_index import sections
from fde_extents import eh_frame_records

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
# --emit-relocs keeps the linker's relocation records in the probe ELF; it does not change code.
CARGO = ["cargo", "+1.95.0", "rustc", "--offline", "--locked", "--release"]
LINK = ["--", "-Clink-arg=-Wl,--emit-relocs"]
PROBE = "map_widths_probe"
# Target GOT slots pinned by address: allocator boundary and alloc/core failure paths.
PINNED = {"je_malloc": 0x64df480, "je_sdallocx": 0x64df4a0, "handle_alloc_error": 0x64df490, "handle_error": 0x64df498,
          "panic_in_cleanup": 0x64df4c0, "unwrap_failed": 0x64df830}


class Elf:
    def __init__(self, data, symbols=False):
        self.data, self.secs = data, sections(data)
        self.plt = [s for s in self.secs if s["name"] in (".plt", ".plt.sec")]
        names = self.table(".dynstr")
        syms = [names[n:names.index(0, n)].decode() for n, *_ in struct.iter_unpack("<IBBHQQ", self.table(".dynsym"))]
        self.got = {}
        for va, info, val in struct.iter_unpack("<QQq", self.table(".rela.dyn")):
            if info & 0xffffffff == 8:
                self.got[va] = val
            elif info & 0xffffffff == 6:
                self.got[va] = syms[info >> 32]
        self.size, self.names = {}, {}
        if symbols:
            names = self.table(".strtab")
            for n, info, _, _, va, size in struct.iter_unpack("<IBBHQQ", self.table(".symtab")):
                if info & 0xf == 2 and size:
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

    def body(self, va):
        s, = [s for s in self.secs if s["name"] == ".text"]
        at = va - s["address"] + s["offset"]
        return self.data[at:at + self.size[va]]

    def in_plt(self, va):
        return any(s["address"] <= va < s["address"] + s["size"] for s in self.plt)

    def fields(self, va):
        lo = bisect.bisect_left(self.rela, (va, 0, -1 << 63))
        hi = bisect.bisect_left(self.rela, (va + self.size[va], 0, -1 << 63))
        return [(a - va, t, add) for a, t, add in self.rela[lo:hi]]


def equal(target, t, probe, p):
    """Bytes equal outside the probe's relocation fields; returns the rows or None."""
    if target.size.get(t) != probe.size.get(p):
        return None
    rows = [dict(offset=o, width=4, type=k, addend=add) for o, k, add in probe.fields(p)]
    if any(r["type"] not in (2, 4, 9) for r in rows):
        return None
    return rows if compare(probe.body(p), target.body(t), rows)["relocation_qualified"] else None


def match(target, t, probe, p):
    """Rows with destinations, or None. Direct and GOT-reached functions must themselves be byte-equal."""
    rows = equal(target, t, probe, p)
    if rows is None:
        return None
    for r in rows:
        o = r["offset"]
        td = t + o - r["addend"] + struct.unpack_from("<i", target.body(t), o)[0]
        pd = p + o - r["addend"] + struct.unpack_from("<i", probe.body(p), o)[0]
        r["target_va"] = hex(td)
        if r["type"] == 4:
            if target.in_plt(td) or probe.in_plt(pd):
                if not (target.in_plt(td) and probe.in_plt(pd)):
                    return None
            elif not (td == t and pd == p) and equal(target, td, probe, pd) is None:
                return None
        elif r["type"] == 9:
            tg, pg = target.got.get(td), probe.got.get(pd)
            if isinstance(tg, str) or isinstance(pg, str):
                if tg != pg:
                    return None
                r["import"] = tg
                continue
            pin = [k for k in PINNED if any(k + "17h" in n or n.endswith(k) for n in probe.names.get(pg, []))]
            if pin:
                if td != PINNED[pin[0]]:
                    return None
                r["pinned"] = pin[0]
            elif equal(target, tg, probe, pg) is None:
                return None
        else:
            s = [s for s in target.secs if s["address"] and s["address"] <= td < s["address"] + s["size"]]
            if not s or s[0]["name"] == ".text":
                return None
            r["section"] = s[0]["name"]
    return rows


def build(path):
    subprocess.run(CARGO + ["--manifest-path", str(HERE / "probe/Cargo.toml"), "--target-dir", str(path)] + LINK,
                   check=True, capture_output=True)
    return (path / "release" / PROBE).read_bytes()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(data) == SHA, "wrong target")
    target = Elf(data)
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        first = build(Path(tmp) / "first")
        second = Elf(build(Path(tmp) / "second"), True)
    probe = Elf(first, True)
    require(probe.table(".text") == second.table(".text"), "build drift")
    functions, blob, rejected = {}, b"", 0
    for t in [int(x, 16) for x in (HERE / "targets.txt").read_text().split()]:
        hits = ((p, match(target, t, probe, p)) for p in sorted(probe.size) if probe.size[p] == target.size[t])
        p, rows = next(((p, r) for p, r in hits if r is not None), (None, None))
        require(p is not None, "no equal probe function for 0x%x" % t)
        body, want = probe.body(p), target.body(t)
        masked = {r["offset"] + i for r in rows for i in range(4)}
        for off in [o for o in range(0, len(want), 61) if o not in masked]:
            bad = bytearray(want)
            bad[off] ^= 1
            require(not compare(body, bad, rows)["relocation_qualified"], "missed mutation")
            rejected += 1
        functions[hex(t)] = dict(fde=target.fdes[t], probe_symbol=probe.names[p][0], body_offset=len(blob),
                                 relocations=rows, target_body_sha256=digest(want), source_body_sha256=digest(body),
                                 comparison=compare(body, want, rows))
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
