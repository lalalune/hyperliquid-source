"""RE-012 #3911. Static replay from repository root. Python 3, Capstone 5."""
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone

sys.dont_write_bytecode = True
sys.path.insert(0, "tools")
from elf_index import sections

HERE = Path(__file__).resolve().parent
WORK = Path("work/i3911-pair-a").resolve()
NODE = Path("artifacts/node/115/hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x26aa030, 0x26aa13b
FLAGS = ("rustc +1.95.0 --target x86_64-unknown-linux-gnu --edition=2021 "
         "--crate-type=staticlib --emit=obj -Copt-level=3 -Coverflow-checks=true "
         "-Clto=thin -Ccodegen-units=1 -Csave-temps -Cllvm-args=-threads=1").split()


def check(ok, context):
    if not ok:
        raise ValueError(context)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def section(data, name):
    s, = (s for s in sections(data) if s["name"] == name)
    return data[s["offset"]:s["offset"] + s["size"]]


def build(cfg=None):
    with tempfile.TemporaryDirectory(dir=WORK) as tmp:
        args = FLAGS + (["--cfg", cfg] if cfg else []) + [HERE / "probe.rs"]
        subprocess.run(args, check=True, cwd=tmp)
        obj, = sorted(Path(tmp).glob("probe.probe.*.rcgu.o"))
        data = obj.read_bytes()
        report = subprocess.check_output(["readelf", "-sWr", obj], text=True)
    code = section(data, ".text.release")
    funcs = {line.split()[-1]: int(line.split()[2]) for line in report.splitlines()
             if " FUNC " in line}
    check(funcs["release"] == len(code), "STT_FUNC")
    return code, data, funcs, report


def rela(report, name):
    table = report.split("Relocation section '.rela" + name + "'")[1].split("\n\n")[0]
    for line in table.splitlines()[2:]:
        off, info, kind, _, sym, sign, value = line.split()
        yield int(off, 16), kind, sym, int(sign + value, 16)


def frame(eh, offset):
    size, = struct.unpack_from("<I", eh, offset)
    return eh[offset:offset + size + 4]


def registry():
    # Read one shard at a time, never the generated catalogue.
    paths = [Path("research/byte-windows.json"), *sorted(Path("research/byte-windows").glob("*.json"))]
    for path in paths:
        for row in json.loads(path.read_bytes())["windows"]:
            if row["target"] != "node115":
                continue
            a, b = row["start"], row["end"]
            check(b <= START or a >= END, ("already covered", row["id"]))
            if a in bounds:
                check(b == bounds[a] and row["target_body_sha256"] == sha(body(a)), row["id"])
                print("registry", hex(a), row["id"])
    print(len(paths), "registry files checked, zero overlaps")


WORK.mkdir(parents=True, exist_ok=True)
os.environ.update(TMPDIR=str(WORK), LC_ALL="C", CARGO_NET_OFFLINE="true", CARGO_BUILD_JOBS="1")
node = NODE.read_bytes()
check(sha(node) == SHA, "node digest")
print(HERE.name, "Linux x86-64 #115", SHA)
print(" ".join(FLAGS), "probe.rs")
print("Python", sys.version.split()[0], "Capstone", capstone.__version__)
print(subprocess.check_output(["readelf", "--version"], text=True).splitlines()[0])
print(subprocess.check_output(["rustc", "+1.95.0", "-vV"], text=True).strip())
sec = {s["name"]: s for s in sections(node)}
text, eh = sec[".text"], sec[".eh_frame"]
shift = text["address"] - text["offset"]
unwind = section(node, ".eh_frame")
bounds, observations = {}, []
for offset in (0x99958, 0x99b1c, 0x9a6cc, 0x386af0, 0x4870d4, 0x4889d0, 0x48bb34, 0x4de80c):
    f = frame(unwind, offset)
    back, delta, length = struct.unpack_from("<IiI", f, 4)
    cie = frame(unwind, offset + 4 - back)
    check(cie[8:12] == b"\x01zR\0" or cie[8:14] == b"\x01zPLR\0", "CIE")
    check(cie[16] == 0x1b if cie[10:11] == b"R" else cie[24] == 0x1b, "pcrel/sdata4")
    a = eh["address"] + offset + 8 + delta
    check(text["address"] <= a < a + length <= text["address"] + text["size"], "text")
    bounds[a] = a + length
    observations.append(dict(offset=hex(offset), start=hex(a), end=hex(a+length), fde=f.hex()))
check(bounds[START] == END, "complete FDE")


def body(a):
    return node[a-shift:bounds[a]-shift]


if "--registry" in sys.argv:
    registry()
dis = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
dis.detail = True
edges = []


def inspect(a, sites):
    instructions = {i.address: i for i in dis.disasm(body(a), a)}
    check(sum(i.size for i in instructions.values()) == len(body(a)), hex(a))
    for site, opcode in sites.items():
        i = instructions[site]
        check(i.bytes.startswith(bytes.fromhex(opcode)), hex(site))
        edges.append([hex(site), i.bytes.hex(), i.mnemonic, i.op_str])
    return instructions


def dest(i):
    return i.address + i.size + struct.unpack("<i", i.bytes[-4:])[0]


entry = inspect(0x2b67e50, {0x2b688b4: "e8"})
caller = inspect(0x26fe940, {0x26ff1c4: "e8", 0x26ff1d4: "488dbc24f8000000",
                             0x26ff1dc: "e8", 0x26ff1e1: "eb14", 0x26ff1fa: "e8"})
check(dest(entry[0x2b688b4]) == 0x26fe940 and dest(caller[0x26ff1dc]) == START
      and dest(caller[0x26ff1fa]) == 0x63f0a50, "caller path")
# Independent endpoints from the value-only cleanup and another Result cleanup.
value = inspect(dest(caller[0x26ff1c4]), {0x26b1a68: "ff15", 0x26b1aa2: "e9"})
other = inspect(0x26a97a0, {0x26a97d3: "ff25", 0x26a97d9: "488b7f18", 0x26a97dd: "e9"})
slot, pair, io = dest(value[0x26b1a68]), dest(value[0x26b1aa2]), dest(other[0x26a97dd])
check(slot == dest(other[0x26a97d3]) == 0x64df4a0 and pair in bounds and io in bounds, "siblings")
binding, = [(p, t, v) for p, t, v in struct.iter_unpack("<QQq", section(node, ".rela.dyn")) if p == slot]
check(binding == (slot, 8, 0x635de30) and binding[2] in bounds, "allocator RELATIVE")

src, obj, funcs, report = build()
check(build()[:2] == (src, obj), "two builds")
check(len(src) == END - START, "extent")
fields = list(rela(report, ".text.release"))
check([r[0] for r in fields] == [101, 154, 189, 247, 263], "RELA offsets")
links = []
for off, kind, symbol, add in fields:
    if symbol == "_rjem_sdallocx":
        address = slot
        check(kind == "R_X86_64_GOTPCREL" and src[off-2:off] in (b"\xff\x15", b"\xff\x25"), kind)
    else:
        check(kind == "R_X86_64_PLT32" and src[off-1] == 0xe9, kind)
        check("probe..Pair" in symbol or "repr_bitpacked..Repr" in symbol, symbol)
        address = pair if "probe..Pair" in symbol else io
    check(add == -4 and src[off:off+4] == bytes(4), "unplaced")
    links.append(dict(offset=off, width=4, kind=kind, symbol=symbol, addend=add,
                      referent=hex(address), local_size=funcs.get(symbol.removeprefix(".text.")),
                      target_size=bounds[address]-address if address != slot else None))


def place(code, rows):
    result = bytearray(code)
    for row in rows:
        off = row["offset"]
        displacement = int(row["referent"], 16) + row["addend"] - (START + off)
        struct.pack_into("<i", result, off, displacement)
    return result


placed = place(src, links)
target = body(START)
check(placed == target, "all placed bytes")
ops = inspect(START, {0x26aa093: "ff15", 0x26aa0c9: "e9", 0x26aa0eb: "ff15",
                      0x26aa125: "ff25", 0x26aa136: "e9"})
check([dest(i) for i in ops.values() if i.mnemonic in ("jmp", "call") and
       (i.mnemonic == "call" or "rip" in i.op_str or not START <= i.operands[0].imm < END)]
      == [slot, pair, slot, slot, io], "outgoing transfers")
source_eh = section(obj, ".eh_frame")
pc, = [o for o, k, s, a in rela(report, ".eh_frame")
       if (k, s, a) == ("R_X86_64_PC32", ".text.release", 0)]
sf, tf = frame(source_eh, pc-8), frame(unwind, 0x99b1c)
check(frame(source_eh, 0) == frame(unwind, 0) and struct.unpack_from("<I", sf, 4)[0] == pc-4
      and struct.unpack_from("<I", tf, 4)[0] == 0x99b20 and sf[:4]+sf[12:] == tf[:4]+tf[12:], "CFI")

few = build("fewer_variants")[0]
unrooted = build("no_tree_root")[0]
check([i for i, (x,y) in enumerate(zip(src, few, strict=True)) if x != y] == [20], "variant control")
check(len(unrooted) == 311 and place(few, links) != target, "source controls")
for index, row in enumerate(links):
    altered = links.copy()
    altered[index] = dict(row, referent=hex(int(row["referent"], 16) + 8))
    check(place(src, altered) != target, ("wrong referent accepted", index))
for i in range(len(target)):
    bad = bytearray(target)
    bad[i] ^= 1
    check(bad != placed, ("mutation accepted", i))
check(target[:-1] != placed, "truncation")
raw = sum(x == y for x, y in zip(src, target))
excluded = {o+i for o, *_ in fields for i in range(4)}
outside = sum(x == y for i, (x, y) in enumerate(zip(src, target)) if i not in excluded)
check(outside == len(src)-len(excluded), "outside fields")
metrics = dict(length=len(src), raw_equal=raw, outside_fields=outside, placed_equal=len(placed),
               mutations_rejected=len(target), wrong_referents_rejected=len(links), truncations_rejected=1)
records = dict(target_sha256=SHA, file_offset=hex(START-shift), fdes=observations, xrefs=edges,
               source_sha256=sha(src), target_body_sha256=sha(target), target_hex=target.hex(),
               placed_sha256=sha(placed), source_fde=sf.hex(), cie=frame(unwind,0).hex(),
               allocator_rela=list(map(hex,binding)), relocations=links, metrics=metrics,
               controls=dict(fewer_variants=few.hex(), no_tree_root=unrooted.hex()),
               error_rs_sha256=sha(Path("src/bincode-fork/src/error.rs").read_bytes()))
for name, data in [("placed.hex", (placed.hex()+"\n").encode()),
                   ("rebuilt.hex", (src.hex()+"\n").encode()),
                   ("records.json", (json.dumps(records, indent=2)+"\n").encode())]:
    if "--emit" in sys.argv:
        (HERE/name).write_bytes(data)
    check((HERE/name).read_bytes() == data, name)
print("two identical objects, CIE and FDE program match", metrics)
print("controls: five variants change byte 20 only, no tree root gives 311 bytes")
print("PASS", hex(START), hex(END), sha(target))
