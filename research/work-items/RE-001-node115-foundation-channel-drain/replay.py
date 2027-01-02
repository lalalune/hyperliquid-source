"""RE-001 #3906. Compare an entire 88-byte-message channel destructor, offline."""
from io import BytesIO
import json
from pathlib import Path
import struct
import subprocess
import sys

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
OUT = Path("work/re001-chan-drain")
sys.path.insert(0, "research/work-items/RE-001-node115-foundation-counted-drops")
from replay import Image, SHA, SHARD, capstone, destination, digest, elftools, prior
from vaults_registry_i3925 import load, upsert_windows

START, END = 0x5a42870, 0x5a42a17
POP = 0x58189f0
FREE = (9, "_rjem_sdallocx", 0x64df4a0, 0x635de30)
PANIC = (9, "panic_in_cleanup", 0x64df4c0, 0x1680cab)
DRAIN = {
    23: FREE,
    30: (9, "9drop_slow", 0x64e4fd0, 0x5a8d060),
    62: (4, "3pop", POP, None),
    338: FREE,
    368: (4, "_Unwind_Resume", 0x63f0a50, None),
    413: PANIC,
    419: PANIC,
}
QUEUE = {
    126: FREE,
    518: (2, "anon.", 0x64b0d50, None),
    524: (9, "unwrap_failed", 0x64df830, 0x1680c10),
}


def build(mode):
    image = Image((OUT / mode / "main").read_bytes())
    elf = ELFFile(BytesIO(image.data))
    symbol, = [s for s in elf.get_section_by_name(".symtab").iter_symbols()
               if "drop_in_place$LT$tokio..sync..mpsc..chan..Chan$LT$up..Message" in s.name]
    pc = symbol["st_value"]
    if not (symbol["st_size"] == len(image.body(pc)) == END-START):
        raise AssertionError()
    print(mode, symbol.name, hex(pc), digest(image.body(pc)))
    return image, pc


def fields(image, pc):
    elf = ELFFile(BytesIO(image.data))
    section = elf.get_section_by_name(".rela.text")
    symbols = elf.get_section(section["sh_link"])
    for addr, info, add in struct.iter_unpack("<QQq", section.data()):
        if pc <= addr < image.frames[pc]["end"]:
            if not (add == -4):
                raise AssertionError()
            yield addr-pc, info & 0xffffffff, symbols.get_symbol(info >> 32).name


def compare(src, pc, target, va, expected, seen, negative=False):
    a, b = src.body(pc), target.body(va)
    if not (len(a) == len(b)):
        raise AssertionError()
    mask, rels, bindings = set(), [], []
    for (off, kind, sym), (pos, (typ, stem, dest, referent)) in zip(
            fields(src, pc), expected.items(), strict=True):
        if not ((off, kind) == (pos, typ) and stem in sym):
            raise AssertionError()
        if not (destination(b, va, off) == dest):
            raise AssertionError()
        operand = destination(a, pc, off)
        if not (seen.setdefault(dest, operand) == operand):
            raise AssertionError()
        if kind == 9:
            if not (target.slots[dest] == referent and referent in target.frames):
                raise AssertionError()
            if not (src.slots[operand] in src.frames):
                raise AssertionError()
        elif kind == 2:
            for img, addr in ((src, operand), (target, dest)):
                n, line, col = struct.unpack("<QII", img.read(addr+8, 16))
                if not ((line, col) == (416, 45)):
                    raise AssertionError()
                if not (img.read(img.slots[addr], n).endswith(b"/src/sync/mpsc/list.rs")):
                    raise AssertionError()
                print("list.rs", line, col, "path length", n)
        elif dest == POP:
            if not (a[off-1] == 0xe8 and operand in src.frames):
                raise AssertionError()
        else:
            for img, addr in ((src, operand), (target, dest)):
                jump = img.read(addr, 6)
                if not (jump[:2] == b"\xff\x25" and img.plt[destination(jump, addr, 2)] == stem):
                    raise AssertionError()
        mask.update(range(off, off+4))
        rels.append(dict(offset=off, width=4, kind=kind, addend=-4))
        bindings.append(dict(symbol=sym, source=operand, target=dest, relative_addend=referent))
        if not negative:
            print(hex(off), kind, sym, hex(operand), "->", hex(dest),
                  hex(referent) if referent else "direct")
    if not (len(mask) == 4*len(expected)):
        raise AssertionError()
    diffs = [i for i, (x,y) in enumerate(zip(a,b)) if x != y and i not in mask]
    if negative:
        print("inline(always) outside differences", [(i, a[i], b[i]) for i in diffs])
        if not (diffs == [72, 83]):
            raise AssertionError()
        return
    if not (not diffs):
        raise AssertionError()

    def accepts(candidate):
        return (len(candidate) == len(a)
                and all(x == y for i, (x, y) in enumerate(zip(a, candidate)) if i not in mask)
                and all(destination(candidate, va, off) == row[2] for off, row in expected.items()))

    if not (accepts(b) and not accepts(b[:-1]) and not accepts(b+b"\xcc")):
        raise AssertionError()
    for i in range(len(b)):
        bad = bytearray(b)
        bad[i] ^= 1
        if not (not accepts(bad)):
            raise AssertionError()
    raw = sum(x == y for x, y in zip(a, b))
    print(hex(va), hex(va+len(b)), "raw", raw, "of", len(b), "outside", len(b)-len(mask),
          "rejected", len(b), "flips plus short and long")
    return dict(start=va, end=va+len(b), source_body_sha256=digest(a),
                target_body_sha256=digest(b), raw_equal_bytes=raw,
                unmasked_equal_bytes=len(b)-len(mask), relocations=rels, bindings=bindings)


def replay():
    target = Image(prior.target_data())
    if not (digest(target.data) == SHA and target.frames[START]["end"] == END):
        raise AssertionError()
    print("RE-001 #3906 node #115", SHA, "capstone", capstone.__version__,
          "pyelftools", elftools.__version__)
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
    caller = 0x5a8d420
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    if not (len(target.body(caller)) == 109):
        raise AssertionError()
    site, = [i for i in md.disasm(target.body(caller), caller) if i.address == 0x5a8d42e]
    if not (site.mnemonic == "call" and int(site.op_str, 16) == START):
        raise AssertionError()
    print("caller", hex(site.address), site.bytes.hex(), site.mnemonic, site.op_str)
    subprocess.run(["bash", str(HERE / "build.sh")], check=True)
    alt, alt_pc = build("always")
    compare(alt, alt_pc, target, START, DRAIN, {}, negative=True)
    src, pc = build("inline")
    repeat, second = build("repeat")
    if not (src.body(pc) == repeat.body(second)):
        raise AssertionError()
    cfi, lsda = target.unwind(START)
    if not (src.unwind(pc) == repeat.unwind(second) == (cfi, lsda)):
        raise AssertionError()
    print("FDE", hex(target.frames[START]["fde"]), cfi.hex(),
          "LSDA", hex(target.frames[START]["lsda"]), lsda.hex())
    seen = {}
    record = compare(src, pc, target, START, DRAIN, seen)
    pop = compare(src, seen[POP], target, POP, QUEUE, seen)
    inner = src.body(src.slots[seen[0x64e4fd0]])
    print("Arc finalizer source vs target", len(inner), len(target.body(0x5a8d060)))
    if not (len(inner) == 254 and len(target.body(0x5a8d060)) == 240):
        raise AssertionError()
    return src.body(pc), dict(target_sha256=SHA, drain=record, pop_control=pop,
                              inner_source_sha256=digest(inner), inner_source_length=len(inner),
                              inner_target_length=240)


def main():
    if not __debug__ or sys.argv[1:] not in ([], ["--register"]):
        raise SystemExit("Run python3 replay.py [--register] with assertions enabled")
    body, result = replay()
    record = result["drain"]
    ev, binary = HERE / "windows.json", HERE / "body.bin"
    files = {ev: (json.dumps(result, indent=2)+"\n").encode(), binary: body}
    pins = {str(path): digest(data) for path, data in files.items()}
    row = dict(id="node115-foundation-channel-drain-5a42870",
               label="Tokio Chan drop for an 88-byte message with shared rows (layout witness)",
               component="foundation", dependency="rust-core", target="node115",
               start=START, end=END, target_body_sha256=record["target_body_sha256"],
               source=dict(path=str(binary), encoding="binary", offset=0, body_sha256=digest(body)),
               source_kind="rustc 1.95.0 ThinLTO drop glue, Tokio 1.53.1 with inline hint",
               boundary_basis="Complete .text FDE reached from 0x5a8d42e with matching CFI and LSDA",
               evidence=str(ev), relocations=dict(path=str(ev), pointer=["drain", "relocations"]))
    registry = load()
    overlaps = [w for w in registry["windows"] if w["target"] == "node115"
                and w["start"] < END and w["end"] > START]
    if "--register" in sys.argv:
        if not (overlaps in ([], [row])):
            raise AssertionError([w["id"] for w in overlaps])
        for path, data in files.items():
            path.write_bytes(data)
        upsert_windows([row], shard=SHARD, evidence=pins)
    else:
        if not (overlaps == [row]):
            raise AssertionError()
        if not (all(path.read_bytes() == data for path, data in files.items())):
            raise AssertionError()
        if not (all(registry["evidence_sha256"][key] == val for key, val in pins.items())):
            raise AssertionError()
    print("verified one rust-core window", len(body), "bytes")


if __name__ == "__main__":
    main()
