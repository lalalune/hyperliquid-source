"""Static #115 Arc finalizers reached from the out_recver capture."""
from io import BytesIO
import json
from pathlib import Path
import struct
import subprocess
import sys

from elftools.elf.elffile import ELFFile


def _strict_all(iterable):
    """strict-all: like all(), but an empty iterable is False, not vacuously True."""
    items = list(iterable)
    return bool(items) and all(items)


HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
OUT = Path("work/re001-lock-finalizers")
sys.path.insert(0, "research/work-items/RE-001-node115-foundation-counted-drops")
from replay import Image, SHA, SHARD, capstone, destination, digest, elftools, prior
from vaults_registry_i3925 import load, upsert_windows

# Each tuple pins the source symbol, linked operand and (for GOT) RELATIVE addend.
FREE = ("_rjem_sdallocx", 0x64df4a0, 0x635de30)
LOCK = ("up..Registered", 0x64e1088, 0x15516f0)
TAIL = ("main..Tail", 0x5a39fb0, None)
PANIC = ("panic_in_cleanup", 0x64df4c0, 0x1680cab)
RESUME = ("_Unwind_Resume", 0x63f0a50, None)
LARGE = {22: LOCK, 34: TAIL, 70: FREE, 101: LOCK, 113: TAIL, 142: FREE,
         150: RESUME, 156: PANIC}
# End, source Arc type discriminator, target caller FDE + slot, label, displacements.
CASES = {
    0x5a8e150: (0x5a8e22b, "btree..set..BTreeSet", 0x5a56f00, 0x64e6f08,
                "tree with plain entries",
                {119: ("10dying_next", 0x51dc470, None), 165: FREE, 207: FREE, 215: RESUME}),
    0x5a8e320: (0x5a8e3c0, "main..Other", 0x5a4e800, 0x64e7260,
                "lock with 408-byte ring entries", {12: ("main..Owned", 0x5a44620, None), **LARGE}),
    0x5a8e800: (0x5a8e8a0, "main..Prefix$LT$alloc..sync..Arc", 0x5a4e800, 0x64e7258,
                "lock with 40-byte ring entries", {12: ("main..Owned", 0x5a404e0, None), **LARGE}),
    0x5a8f2e0: (0x5a8f39d, "std..collections..hash..map..HashMap", 0x5a4e800, 0x64e72c8,
                "lock with 40-byte hash buckets",
                {62: FREE, 72: LOCK, 81: TAIL, 117: FREE, 142: TAIL, 171: FREE,
                 179: RESUME, 185: PANIC}),
}


class Build(Image):
    def __init__(self, mode):
        super().__init__((OUT / mode / "main").read_bytes())
        elf = ELFFile(BytesIO(self.data))
        sym = elf.get_section_by_name(".symtab")
        self.functions = {}
        for s in sym.iter_symbols():
            if s["st_info"]["type"] == "STT_FUNC" and s["st_size"]:
                self.functions[s["st_value"]] = (s.name, s["st_size"])
        self.fields = {}
        for addr, info, add in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.text").data()):
            s = sym.get_symbol(info >> 32)
            self.fields[addr] = (info & 0xffffffff, s.name, s["st_value"], add)

    def locate(self, tag):
        # Use the concrete Arc drop shim to identify each monomorphization before comparison.
        shim, = [pc for pc, (name, n) in self.functions.items()
                 if "drop_in_place$LT$alloc..sync..Arc$LT$" in name and tag in name and n == 15]
        body = self.body(shim)
        assert body[9] == 0xe9 and len(body) == 15
        pc = destination(body, shim, 10)
        name, n = self.functions[pc]
        assert "9drop_slow" in name and n == len(self.body(pc))
        return pc


def unwind(img, pc):
    frame = img.frames[pc]
    lsda, fde = frame["lsda"], frame["fde"]
    if img.read(lsda, 3) == b"\xff\xff\x01":
        size = img.read(lsda+3, 1)[0]
        assert size < 128 and img.read(fde+16, 1) == b"\x04"
        n, = struct.unpack("<I", img.read(fde, 4))
        return img.read(fde+21, n-17), img.read(lsda, 4+size)
    return img.unwind(pc)


def edges(img, caller, slot, va):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    hits = []
    for ins in md.disasm(img.body(caller), caller):
        if ins.mnemonic in ("call", "jmp") and "rip" in ins.op_str:
            if ins.address + ins.size + ins.disp == slot:
                hits.append(ins.address)
                print("caller", hex(ins.address), ins.bytes.hex(), hex(slot), "->", hex(va))
    assert hits and img.slots[slot] == va
    return hits


def compare(src, repeat, target, va, seen):
    end, tag, caller, slot, label, expected = CASES[va]
    pc = src.locate(tag)
    pc2 = repeat.locate(tag)
    a, b = src.body(pc), target.body(va)
    assert len(a) == len(b) == end-va and a == repeat.body(pc2)
    for image, start in ((src, pc), (repeat, pc2), (target, va)):
        text = ELFFile(BytesIO(image.data)).get_section_by_name(".text")
        assert text["sh_addr"] <= start < start + len(a) <= text["sh_addr"] + text["sh_size"]
    print(hex(va), hex(end), label, src.functions[pc][0], hex(pc), digest(a))
    hits = edges(target, caller, slot, va)
    cfi, lsda = unwind(target, va)
    cf, ls = unwind(src, pc)
    assert (cf, ls) == unwind(repeat, pc2) and ls == lsda
    assert cfi.rstrip(b"\0") == cf.rstrip(b"\0")
    print("FDE", hex(target.frames[va]["fde"]), "CFI target/source", cfi.hex(), cf.hex(),
          "LSDA", hex(target.frames[va]["lsda"]), lsda.hex())
    rels, bindings, mask = [], [], set()
    assert {k-pc for k in src.fields if pc <= k < pc+len(a)} == set(expected)
    for off, (stem, dest, ref) in expected.items():
        kind, name, value, add = src.fields[pc+off]
        assert src.fields[pc+off] == repeat.fields[pc2+off]
        assert destination(b, va, off) == dest
        actual = destination(a, pc, off)
        assert seen.setdefault(dest, actual) == actual
        if ref is not None:
            assert kind == 9 and add == -4 and target.slots[dest] == ref
            assert src.slots[actual] == value and ref in target.frames and value in src.frames
            linked, target_pc = value, ref
        else:
            assert kind == 4 and a[off-1] == 0xe8
            if stem == "_Unwind_Resume":
                for img, addr in ((src, actual), (target, dest)):
                    j = img.read(addr, 6)
                    assert j[:2] == b"\xff\x25" and img.plt[destination(j, addr, 2)] == stem
            else:
                assert actual == value + add + 4 and actual in src.frames and dest in target.frames
                if not name:  # Local .text section relocation with a section-relative addend.
                    name = src.functions[actual][0]
            linked, target_pc = actual, dest
        assert stem in name
        lengths = None if stem == "_Unwind_Resume" else [len(src.body(linked)), len(target.body(target_pc))]
        print("field", off, kind, add, name, hex(actual), hex(dest), hex(target_pc), lengths)
        mask.update(range(off, off+4))
        rels.append(dict(offset=off, width=4, kind=kind, addend=add))
        bindings.append(dict(symbol=name, source=actual, target=dest, source_function=linked,
                             target_function=target_pc, source_target_lengths=lengths))
    assert len(mask) == 4*len(rels)

    def accepts(buf):
        return (len(buf) == len(a) and all(x == y for i, (x, y) in enumerate(zip(a, buf)) if i not in mask)
                and all(destination(buf, va, i) == item[1] for i, item in expected.items()))

    assert accepts(b) and not accepts(b[:-1]) and not accepts(b+b"\0")
    for i in range(len(b)):
        bad = bytearray(b)
        bad[i] ^= 1
        assert not accepts(bad)
    raw = sum(x == y for x, y in zip(a, b))
    print("raw", raw, "/", len(b), "outside", len(b)-len(mask), "rejected", len(b), "flips, short, long")
    return a, dict(start=va, end=end, source_body_sha256=digest(a), target_body_sha256=digest(b),
                   raw_equal_bytes=raw, unmasked_equal_bytes=len(b)-len(mask), relocations=rels,
                   bindings=bindings, callers=hits, cfi_source=cf.hex(), cfi_target=cfi.hex(), lsda=ls.hex())


def main():
    if not __debug__ or sys.argv[1:] not in ([], ["--register"]):
        raise SystemExit("Run compare.py [--register] with assertions enabled")
    print("RE-001 #3906 node #115", SHA, "capstone", capstone.__version__, "pyelftools", elftools.__version__)
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
    target = Image(prior.target_data())
    assert digest(target.data) == SHA
    subprocess.run(["bash", str(HERE / "build.sh")], check=True)
    src, repeat, control = map(Build, ("first", "repeat", "control"))
    seen, records, rows, bodies = {}, [], [], bytearray()
    binary, ev = HERE / "bodies.bin", HERE / "windows.json"
    for va in CASES:
        a, rec = compare(src, repeat, target, va, seen)
        rows.append(dict(id=f"node115-foundation-lock-finalizers-{va:x}",
                         label=f"Arc::drop_slow layout witness, {CASES[va][4]}",
                         component="foundation", dependency="rust-alloc", target="node115",
                         start=va, end=rec["end"], target_body_sha256=rec["target_body_sha256"],
                         source=dict(path=str(binary), encoding="binary", offset=len(bodies),
                                     body_sha256=digest(a)),
                         source_kind="rustc 1.95.0 ThinLTO Arc finalizer, inferred payload layout",
                         boundary_basis="Complete .text FDE, caller GOT and LSDA checked",
                         evidence=str(ev), relocations=dict(path=str(ev), pointer=["windows", len(records), "relocations"])))
        records.append(rec)
        bodies.extend(a)
    assert len(set(seen.values())) == len(seen)
    va = 0x5a8f2e0
    alt = control.body(control.locate(CASES[va][1]))
    mask = {i+j for i in CASES[va][-1] for j in range(4)}
    diff = [i for i, (x, y) in enumerate(zip(alt, target.body(va), strict=True)) if x != y and i not in mask]
    print("RandomState control", len(alt), "differences outside fields", diff)
    assert diff == [69, 79, 99, 140, 160]
    lock = src.slots[seen[LOCK[1]]]
    a, b = src.body(lock), target.body(LOCK[2])
    mask = {k-lock+j for k in src.fields if lock <= k < lock+len(a) for j in range(4)}
    diff = [i for i, (x, y) in enumerate(zip(a, b, strict=True)) if x != y and i not in mask]
    print("lock helper diagnostic", len(a), "unmasked differences", diff)
    assert diff
    result = dict(target_sha256=SHA, windows=records)
    files = {ev: (json.dumps(result, indent=2)+"\n").encode(), binary: bytes(bodies)}
    pins = {str(path): digest(data) for path, data in files.items()}
    registry = load()
    overlaps = [w for w in registry["windows"] if w["target"] == "node115"
                and any(w["start"] < r["end"] and w["end"] > r["start"] for r in rows)]
    if "--register" in sys.argv:
        assert _strict_all(any(all(w[k] == r[k] for k in ("id", "component", "start", "end",
                                                    "target_body_sha256", "evidence"))
                       for r in rows) for w in overlaps), [w["id"] for w in overlaps]
        for path, data in files.items():
            path.write_bytes(data)
        upsert_windows(rows, shard=SHARD, evidence=pins)
    else:
        assert sorted(overlaps, key=lambda w: w["start"]) == rows
        assert _strict_all(path.read_bytes() == data for path, data in files.items())
        assert _strict_all(registry["evidence_sha256"][key] == val for key, val in pins.items())
    print("verified", len(rows), "rust-alloc FDEs", len(bodies), "bytes",
          sum(r["raw_equal_bytes"] for r in records), "raw",
          sum(r["unmasked_equal_bytes"] for r in records), "outside")


if __name__ == "__main__":
    main()
