#!/usr/bin/env python3
"""RE-009 #3910. Compare Rust snapshot cleanup metadata. Never run either ELF."""
import hashlib
import json
import mmap
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SRC = (HERE.parent / "RE-009-i3910-storage-snapshot-drops-wave2").relative_to(ROOT)
NODE = Path("artifacts/node/115/hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
INPUTS = {"jem_shim.rs": "0cf5fa5113e83d7257e55cf910aeee502beeac0e66aa2ddebdf0313ac3f40ef3",
          "snapshot_drops.rs": "2582cf1c166e24f1700293dfc9ca9b8d4ecedd96b659198d2ba0df63bd7798d5"}
# Explicit placement hypotheses from the target. Never select by byte similarity.
# text, eh_frame_hdr row, FDE, gcc_except_table, size of text
MAP = {
    "Swap208": (0x24a9b70, 0xbc88e4, 0x1113b84, 0x2200fc, 952),
    "Swap200": (0x24aa210, 0xbc8904, 0x1113cec, 0x2201b4, 952),
    "Elem208": (0x24ab0b0, 0xbc899c, 0x1113fec, 0x220338, 202),
    "Elem200": (0x24ab350, 0xbc89c4, 0x11140bc, 0x22038c, 202),
    "Node168": (0x230af10, 0xbc17a4, 0x10f4098, 0x20dcd0, 297),
}
CIE, SLOT, PLT = 0x103d604, 0x64efa28, 0x63f0a50
DYN = {SLOT: 0x5cad7b0, 0x64df4a0: 0x635de30, 0x64df4c0: 0x1680cab}
DW = "DW.ref.rust_eh_personality"


def check(ok, why):
    if not ok:
        raise ValueError(why)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def build(out):
    flags = ["rustc", "+1.95.0", "--edition=2024", "-Copt-level=3", "-Coverflow-checks=yes"]
    shim = out / "libjem_shim.rlib"
    subprocess.run(flags + ["--crate-type=rlib", "--crate-name=jem_shim", "-Ccodegen-units=1",
                            "-o", shim, SRC / "jem_shim.rs"], check=True)
    subprocess.run(flags + ["--crate-type=bin", "--crate-name=snapshot_drops", "-Ccodegen-units=16",
                            "-Clto=thin", "-Csave-temps", "-Clink-arg=-Wl,--emit-relocs,--threads=1",
                            "--extern", f"jem_shim={shim}", "-o", out / "probe",
                            SRC / "snapshot_drops.rs"], check=True)
    return [next(out.glob(f"probe.snapshot_drops.*-cgu.{i}.rcgu.o")).read_bytes() for i in (0, 1)]


class Elf:
    """Only little-endian x86-64 ET_REL and the pinned PIE."""
    def __init__(self, data, kind):
        self.data = data
        check(data[:6] == b"\x7fELF\x02\x01" and struct.unpack_from("<HH", data, 16) == (kind, 62), "ELF")
        off, = struct.unpack_from("<Q", data, 40)
        step, count, names = struct.unpack_from("<HHH", data, 58)
        rows = [struct.unpack_from("<IIQQQQIIQQ", data, off + i*step) for i in range(count)]
        self.names = [self.string(rows[names][4] + s[0]) for s in rows]
        self.sec = {name: s[3:6] for name, s in zip(self.names, rows)}

    def string(self, pos):
        end = self.data.find(b"\0", pos)
        check(end >= pos, "string table")
        return self.data[pos:end].decode()

    def get(self, name, start=0, size=None):
        base, off, n = self.sec[name]
        if size is None:
            size = n - start
        check(0 <= start <= start + size <= n, name)
        return self.data[off+start:off+start+size]

    def va(self, name, addr, n):
        return self.get(name, addr-self.sec[name][0], n)

    def function(self, name, n):
        section = self.names.index(".text." + name)
        matches = [self.string(self.sec[".strtab"][1]+i)
                   for i, info, _, idx, val, size in struct.iter_unpack("<IBBHQQ", self.get(".symtab"))
                   if info & 15 == 2 and idx == section and (val, size) == (0, n)]
        check(matches == [name], "STT_FUNC")

    def rels(self, name):
        dynamic = name in (".dyn", ".plt")
        sym, strings = (".dynsym", ".dynstr") if dynamic else (".symtab", ".strtab")
        for p, info, add in struct.iter_unpack("<QQq", self.get(".rela" + name)):
            i, _, _, idx, val, _ = struct.unpack("<IBBHQQ", self.get(sym, (info >> 32)*24, 24))
            label = self.string(self.sec[strings][1]+i) if i else self.names[idx]
            check(val == 0, label)
            yield p, info & 0xffffffff, label, add


def dynamic(t):
    rows = [r for r in struct.iter_unpack("<QQq", t.get(".rela.dyn")) if r[0] in DYN]
    check(sorted(rows) == sorted((s, 8, v) for s, v in DYN.items()), "relative addends")
    stub = t.va(".plt", PLT, 6)
    slot = PLT + 6 + struct.unpack_from("<i", stub, 2)[0]
    jump = [r for r in t.rels(".plt") if r[0] == slot]
    check(stub[:2] == b"\xff\x25" and jump == [(slot, 7, "_Unwind_Resume", 0)], "resume PLT")
    return dict(relative=rows, resume_stub=stub.hex(), jump_slot=jump)


def record(data, start):
    n, = struct.unpack_from("<I", data, start)
    check(start >= 0 and start+4+n <= len(data), "frame bounds")
    return data[start:start+4+n]


def rel32(value):
    return struct.pack("<i", value)


def same(a, b):
    check(a == b, "byte mismatch")


def comparison(addr, raw, target, fields):
    placed = bytearray(raw)
    for off, value in fields.items():
        check(0 <= off <= len(raw)-4, "field bounds")
        placed[off:off+4] = rel32(value)
    same(placed, target)
    # Corrupt the input to the byte comparator after placement, bypassing the ELF hash.
    for i in range(len(placed)):
        placed[i] ^= 1
        try:
            same(placed, target)
        except ValueError:
            placed[i] ^= 1
        else:
            raise ValueError("accepted mutation")
    return dict(va=hex(addr), source=raw.hex(), target=target.hex(), fields=fields,
                raw_equal=sum(a == b for a, b in zip(raw, target)), placed_equal=len(target))


def sites(lsda, n, instructions):
    # Only the short header, ULEB call rows and one negative filter seen here.
    check(lsda[:2] == b"\xff\x9b" and lsda[3] == 1 and lsda[2] < 128 and lsda[4] < 128, "LSDA")
    base, end, pos = 3+lsda[2], 5+lsda[4], 5
    check(len(lsda) == base+4 and end+2 <= base and lsda[end:] ==
          b"\x7f\0" + bytes(len(lsda)-end-2), "action chain and tail")

    def uleb():
        nonlocal pos
        v = shift = 0
        while pos < end:
            b = lsda[pos]
            pos += 1
            v |= (b & 127) << shift
            if b < 128:
                return v
            shift += 7
        raise ValueError("truncated call row")

    rows = []
    while pos < end:
        lo, size, pad, action = [uleb() for _ in range(4)]
        hi = lo + size
        check((not rows or rows[-1][1] <= lo) and lo < hi <= n and action in (0, 1)
              and (not pad or pad in instructions) and (pad or not action), "row")
        rows.append([lo, hi, pad, action])
    return rows


def code(t, obj, label, name, symbols, rows, ins):
    pc, _, _, _, n = MAP[label]
    raw = obj.get(".text." + name)
    fields, edges = {}, []
    for p, kind, sym, add in obj.rels(".text." + name):
        if sym == "_rjem_sdallocx":
            dest = 0x64df4a0
        elif sym.endswith("16panic_in_cleanup"):
            dest = 0x64df4c0
        elif sym == "_Unwind_Resume":
            dest = PLT
        else:
            dest = symbols[sym.removeprefix(".text.")]
        indirect = dest in DYN
        site = p - (2 if indirect else 1)
        check(add == -4 and kind == (9 if indirect else 4) and ins[site] in ("call", "jmp"), "xref")
        fields[p] = dest + add - (pc + p)
        # Itanium lookup uses the return address minus one.
        hits = [i for i, (lo, hi, _, _) in enumerate(rows) if lo <= p+3 < hi]
        edges.append([site, ins[site], kind, sym, add, hex(dest), hits[0] if hits else None])
    check({i for i in ins if ins[i] == "call"} == {e[0] for e in edges if e[1] == "call"}, "calls")
    check({pad for _, _, pad, a in rows if a == 1} ==
          {e[0] for e in edges if e[5] == "0x64df4c0"}, "action pads")
    return comparison(pc, raw, t.va(".text", pc, n), fields), edges


def analyze(t, objects):
    out = dict(target_sha256=SHA, sources=INPUTS, objects=[sha(b) for b in objects],
               dynamic=dynamic(t), windows={})
    objs = [Elf(b, 1) for b in objects]
    symbols = {}
    registry = {}
    for shard in ("fp-storage", "storage-a-snapshot-vectors"):
        for row in json.loads(Path(f"research/byte-windows/{shard}.json").read_text())["windows"]:
            if row["component"] == "storage" and row["target"] == "node115":
                registry[row["start"]] = row
    for label, (pc, *_, n) in MAP.items():
        window = registry[pc]
        check(window["end"] == pc+n and sha(t.va(".text", pc, n)) == window["target_body_sha256"],
              "registry target")
        obj = objs[int(label == "Node168")]
        name, = [s[6:] for s in obj.names if s.startswith(".text.") and "drop_in_place" in s
                 and ".."+label+"$GT$" in s and obj.sec[s][2] == n]
        obj.function(name, n)
        symbols[name] = pc
    hdr = t.sec[".eh_frame_hdr"][0]
    check(t.get(".eh_frame_hdr", 0, 4) == b"\x01\x1b\x03\x3b", "header encoding")
    for label, (pc, row, fde, exc, n) in MAP.items():
        obj = objs[int(label == "Node168")]
        name, = [s for s in symbols if symbols[s] == pc]
        table = ".gcc_except_table." + name
        eh = obj.get(".eh_frame")
        rels = list(obj.rels(".eh_frame"))
        f, = [p-8 for p, _, s, _ in rels if s == ".text." + name]
        c = f+4-struct.unpack_from("<I", eh, f+4)[0]
        cf, ff = record(eh, c), record(eh, f)
        check(cf[4:19] == b"\0\0\0\0\x01zPLR\0\x01\x78\x10\x07\x9b" and cf[23:25] == b"\x1b\x1b"
              and ff[12:17] == struct.pack("<IB", n, 4), "CIE/FDE encoding")
        selected = [r for r in rels if c <= r[0] < c+len(cf) or f <= r[0] < f+len(ff)]
        check(selected == [(c+19, 2, DW, 0), (f+8, 2, ".text."+name, 0),
                           (f+17, 2, table, 0)], "frame relocations")
        check(list(obj.rels(".data."+DW)) == [(0, 1, "rust_eh_personality", 0)], DW)
        check(".rela"+table not in obj.names, "unresolved LSDA")
        cie = comparison(CIE, cf, t.va(".eh_frame", CIE, len(cf)), {19: SLOT-CIE-19})
        check(out.setdefault("cie", cie) == cie, "shared CIE")
        index = t.va(".eh_frame_hdr", row, 8)
        check((row-hdr-12) % 8 == 0 and index == rel32(pc-hdr)+rel32(fde-hdr), "index")
        frame = comparison(fde, ff, t.va(".eh_frame", fde, len(ff)),
                           {4: fde+4-CIE, 8: pc-fde-8, 17: exc-fde-17})
        lsda = obj.get(table)
        asm = subprocess.check_output(["objdump", "-d", "--no-show-raw-insn", f"--start-address={pc}",
                                       f"--stop-address={pc+n}", NODE], text=True)
        ins = {int(a, 16)-pc: op for a, op in re.findall(r"(?m)^\s*([0-9a-f]+):\s+(\w+)", asm)}
        rows = sites(lsda, n, ins)
        table_cmp = comparison(exc, lsda, t.va(".gcc_except_table", exc, len(lsda)), {})
        body, edges = code(t, obj, label, name, symbols, rows, ins)
        out["windows"][label] = dict(registry=registry[pc]["id"], symbol=name, header_va=hex(row), header=index.hex(),
                                     object_cie=c, object_fde=f, pc32=selected, frame=frame,
                                     lsda=table_cmp, sites=rows, text=body, edges=edges)
    return out


def controls(t, objects):
    # Keep hash checks outside these local experiments. Redirect only one field at a time.
    obj = Elf(objects[0], 1)
    ls = next(s for s in obj.names if s.startswith(".gcc_except_table.") and "Swap208" in s)
    p = obj.sec[ls][1]
    dyn = t.get(".rela.dyn")
    slot = dyn.index(struct.pack("<QQq", SLOT, 8, DYN[SLOT]))
    _, _, frame, _, _ = MAP["Swap208"]
    rela = obj.get(".rela.eh_frame")
    # Point the first Swap LSDA relocation at the second section symbol.
    ls_reloc = [i*24+8 for i, (_, _, s, _) in enumerate(obj.rels(".eh_frame"))
                if s.startswith(".gcc_except_table.") and "Swap" in s]
    i, j = ls_reloc
    cases = [
        ("wrong compiler LSDA symbol", objects[0], obj.sec[".rela.eh_frame"][1]+i,
         rela[j:j+8], "frame relocations"),
        ("alter action filter", objects[0], p+81, b"\x01", "action chain and tail"),
        ("move pad inside instruction", objects[0], p+7, b"\xb3", "row"),
        ("truncate row stream", objects[0], p+4, b"\x4b", "action chain and tail"),
        ("redirect to identical sibling LSDA", t.data, frame+17,
         rel32(MAP["Swap200"][3]-frame-17), "byte mismatch"),
        ("change personality addend", t.data, t.sec[".rela.dyn"][1]+slot+16,
         struct.pack("<Q", DYN[SLOT]+1), "relative addends"),
    ]
    rejected = []
    for title, source, pos, value, reason in cases:
        if source is t.data:
            before = source[pos:pos+len(value)]
            source[pos:pos+len(value)] = value  # ACCESS_COPY, private pages only
            candidate = objects
        else:
            candidate = [source[:pos]+value+source[pos+len(value):], objects[1]]
        try:
            analyze(t, candidate)
        except ValueError as err:
            check(str(err) == reason, str(err))
            rejected.append(title)
        else:
            raise ValueError("accepted " + title)
        finally:
            if source is t.data:
                source[pos:pos+len(value)] = before
    return rejected


def main():
    os.chdir(ROOT)
    check(sys.argv[1:] in ([], ["--record"]), "usage: verify.py [--record]")
    print(HERE.name, NODE, SHA, flush=True)
    for filename, expected in INPUTS.items():
        check(sha((SRC/filename).read_bytes()) == expected, filename)
    scratch = ROOT / "work/i3910-pair-b"
    scratch.mkdir(parents=True, exist_ok=True)
    os.environ.update(TMPDIR=str(scratch), LC_ALL="C", CARGO_NET_OFFLINE="true", CARGO_BUILD_JOBS="1")
    os.sched_setaffinity(0, {min(os.sched_getaffinity(0))})
    with NODE.open("rb") as file, mmap.mmap(file.fileno(), 0, access=mmap.ACCESS_COPY) as data:
        check(sha(data) == SHA, "target hash")
        t = Elf(data, 3)
        for i in range(2):
            with tempfile.TemporaryDirectory(dir=scratch) as out:
                objects = build(Path(out))
                result = analyze(t, objects)
                print("build", i+1, "CGU 0/1", *result["objects"], flush=True)
                if i == 0:
                    first = result
                else:
                    check(first == result, "build drift")
        result["rejected"] = controls(t, objects)
        check(sha(data) == SHA, "private view")
    windows = list(result["windows"].values())
    metrics = {}
    for part in ("lsda", "frame", "cie", "text"):
        group = [result["cie"]] if part == "cie" else [w[part] for w in windows]
        sums = {k: sum(r[k] for r in group) for k in ("raw_equal", "placed_equal")}
        sums["bytes"] = sum(len(r["source"])//2 for r in group)
        metrics[part] = sums
        print(part, sums)
    metrics["unique_positions_flipped"] = sum(g["bytes"] for g in metrics.values())
    metrics["sites"] = sum(len(w["sites"]) for w in windows)
    metrics["edges"] = sum(len(w["edges"]) for w in windows)
    print("rows", metrics["sites"], "edges", metrics["edges"], "low-bit controls", metrics["unique_positions_flipped"])
    print("rejected", *result["rejected"], sep="\n  ")
    result["metrics"] = metrics
    path = HERE/"records.json"
    raw = json.dumps(result, indent=1)+"\n"
    if sys.argv[1:]:
        path.write_text(raw)
    check(path.read_text() == raw, "record drift")
    print("PASS", path.name, sha(raw.encode()))


if __name__ == "__main__":
    main()
