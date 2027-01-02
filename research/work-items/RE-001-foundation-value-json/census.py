"""Compare the Address/unit ValueState JSON specialization and its cleanup."""
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import sys

import elftools
from elftools.elf.elffile import ELFFile

ROOT = Path.cwd()
PACKET = Path(__file__).resolve().parent.relative_to(ROOT)
WINDOW_PREFIX = "node115-foundation-value-json-"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
spec = importlib.util.spec_from_file_location(
    "state", ROOT / "research/work-items/RE-008-alt-state-decoders/census.py")
state = importlib.util.module_from_spec(spec)
spec.loader.exec_module(state)
from byte_progress import compare
from fde_extents import eh_frame_records

READER, DROP = 0x1f551f0, 0x1da0300
CALLS = {READER: [(0x1dbd910, 0x1dbd9a7), (0x1dc3e30, 0x1dc3fae)],
         DROP: [(READER, 0x1f55a8b)]}
SIZES = {READER: 4154, DROP: 276}
GOT = {0x64df4a0: 0x635de30, 0x64df520: 0x1681da0, 0x64df848: 0x1681e40,
       0x64df4c0: 0x1680cab}
# Ordered #115 destinations. These pin the target operands independently of
# the mask, without modifying the unlinked object or assigning it an address.
EDGES = {
    READER: [
        0x1d75420, 0x1d6d8e0, 0x1d75560, 0x2d71b70, 0x2d7c2b0, 0x1dbe700, 0x1d75420, 0x2d7c2b0,
        0x1d77cf0, 0x1daeb80, 0x1dbe700, 0x5d5168, 0x24a7c50, 0x4325c4, 0x2e31fb0, 0x2d71b70,
        0x64df4a0, 0x24726c0, 0x64df4a0, 0x244be40, 0x1d77b70, 0x1daeb80, 0x64df4a0, 0x1da0300,
        0x5d516b, 0x24a7c50, 0x4325c4, 0x2e31fb0, 0x24794d0, 0x64228c8, 0x6420058, 0x2cf1300,
        0x64df4a0, 0x64228c8, 0x6420058, 0x2cf1300, 0x244be40, 0x1d75420, 0x1d75420, 0x64df4a0,
        0x1d75420, 0x6426750, 0x1d76fd0, 0x2cf8390, 0x5d516b, 0x24a7c50, 0x43351a, 0x2e31fb0,
        0x5d5168, 0x24a7c50, 0x43351a, 0x2e31fb0, 0x1d75420, 0x1d75420, 0x64229e8, 0x64df520,
        0x6424458, 0x64df848, 0x6424440, 0x64df848, 0x6424440, 0x64df520, 0x6424458, 0x64df520,
        0x64229e8, 0x64df520, 0x1d92480, 0x64df4a0, 0x63f0a50, 0x1d92480, 0x64df4c0, 0x1da6400,
        0x1da6400, 0x1da6400, 0x1da6400, 0x64df4c0, 0x1d93c50, 0x1d92480, 0x63f0a50, 0x64df4c0,
    ],
    DROP: [0x64df4a0, 0x244be40, 0x24726c0, 0x64df4a0, 0x1d93c50, 0x63f0a50, 0x64df4c0],
}


def sha(b):
    return hashlib.sha256(b).hexdigest()


def i32(b, i):
    return struct.unpack_from("<i", b, i)[0]


def build_delta(records, bodies_sha, census_sha):
    info, body = (str(PACKET / name) for name in ("census.json", "bodies.bin"))
    row, witness = records
    if not (row["start"] == READER and witness["start"] == DROP):
        raise AssertionError()
    w = dict(id=WINDOW_PREFIX + f"{READER:x}", start=READER, end=row["end"],
             label="serde_json StrRead deserialize_struct for ValueState<Validator, Address, ()> layout (0x1f551f0)",
             component="foundation", dependency="vendored-crates", target="node115",
             target_body_sha256=row["target_body_sha256"], evidence=info,
             source=dict(path=body, encoding="binary", offset=0, length=SIZES[READER],
                         body_sha256=row["source_body_sha256"]),
             source_kind="serde_json 1.0.154, state JSON harness with layout representatives, rustc 1.95.0 ThinLTO",
             boundary_basis="Full #115 .text FDE, both callers, LSDA and cleanup checked",
             relocations=dict(path=info, pointer=["records", 0, "relocations"]))
    return dict(evidence_sha256={info: census_sha, body: bodies_sha}, windows=[w])


def unwind(obj, fn, t, frame):
    name, body, _, index, offset = fn
    if not (offset == 0 and len(body) == len(obj.bytes(index))):
        raise AssertionError()
    eh, = [i for i, s in enumerate(obj.sections) if s.name == ".eh_frame"]
    fields = obj.relocs[eh]
    p, = [x-8 for x, (k, sym, add) in fields.items()
          if sym["st_shndx"] == index and k == 2 and add == 0]
    k, sym, add = fields[p+17]
    j = sym["st_shndx"]
    if not ((k, add, obj.sections[j].name) == (2, 0, ".gcc_except_table." + name)):
        raise AssertionError()
    b, table = obj.bytes(eh), obj.bytes(j)
    q = frame["fde"]
    if not (b[p+12:p+17] == t.raw[q+12:q+17]):
        raise AssertionError()
    cfi = b[p+21:p+4+i32(b, p)]
    actual = t.raw[q+21:q+4+i32(t.raw, q)]
    if not (cfi == actual):
        raise AssertionError((cfi.hex(), actual.hex()))
    lsda = frame["lsda"]
    if not (table and table == t.raw[lsda:lsda+len(table)]):
        raise AssertionError()
    print("CFI", cfi.hex(), "LSDA", len(table), table.hex())
    return cfi.hex(), table.hex()


def check_data(t, obj, other, s, va):
    if va in (0x4325c4, 0x43351a):
        sym, = other.st.get_symbol_by_name(s.name)
        j, off, size = other.referent(sym, 0)
        data = other.bytes(j)[off:off+size]
        if not (size and data == t.read(va, size)):
            raise AssertionError()
        print(hex(va), "format", data.hex())
        return
    j, off, _ = obj.referent(s, 0)
    if not (off == 0):
        raise AssertionError()
    b = obj.bytes(j)
    if va in (0x5d5168, 0x5d516b):
        if not (b == t.read(va, 3) == {0x5d5168: b"vks", 0x5d516b: b"hvs"}[va]):
            raise AssertionError()
        return
    (at, (kind, sym, add)), = obj.relocs[j].items()
    if not ((kind, add) == (1, 0)):
        raise AssertionError()
    if va == 0x64228c8:
        if not (at == 0 and b == t.read(va, 16) == struct.pack("<QQ", 0, 33)):
            raise AssertionError()
        if not (obj.bytes(sym["st_shndx"]) == t.read(t.rel[va], 33) == b"struct ValueState with 2 elements"):
            raise AssertionError()
    elif va in (0x6420058, 0x6426750):
        if not (b == t.read(va, 32) and at == 24 and "8Expected3fmt" in sym.name):
            raise AssertionError()
        if not (t.rel[va+24] == {0x6420058: 0x5c4f180, 0x6426750: 0x292caf0}[va]):
            raise AssertionError()
        if not (t.rel[va+24] in t.fde):
            raise AssertionError()
        print(hex(va), "Expected vtable", b.hex(), hex(t.rel[va+24]), sym.name)
    else:
        if not (at == 0):
            raise AssertionError()
        suffix, line, actual, col = {
            0x64229e8: (b"read.rs", 597, 570, 9),
            0x6424458: (b"de.rs", 1849, 1849, 17),
            0x6424440: (b"de.rs", 1838, 1838, 17),
        }[va]
        _, length, l, c = struct.unpack("<QQII", b)
        _, n, tl, tc = struct.unpack("<QQII", t.read(va, 24))
        if not ((l, tl, c, tc) == (line, actual, col, col)):
            raise AssertionError()
        filename = obj.bytes(sym["st_shndx"])[sym["st_value"]:][:length]
        if not (filename.rstrip(b"\0").endswith(b"/src/" + suffix)):
            raise AssertionError()
        if not (t.read(t.rel[va], n).rstrip(b"\0").endswith(b"/src/" + suffix)):
            raise AssertionError()
        print(hex(va), suffix.decode(), "source/target lines", l, tl, "column", c, "paths differ")


def unit(root, n):
    p, = (Path(root) / "x86_64-unknown-linux-gnu/release/deps").glob(
        f"alt_state_decode_bin-*.alt_state_decode-*.alt_state_decode.*-cgu.{n}.rcgu.o.rcgu.o")
    return p


def main(first, second):
    if not (__debug__ and Path(first).resolve() != Path(second).resolve()):
        raise AssertionError()
    t = state.Target()
    if not (sha(t.raw) == SHA):
        raise AssertionError()
    print("RE-001 #3906 #115", SHA, "pyelftools", elftools.__version__, "Python", sys.version.split()[0])
    print(subprocess.check_output(["rustc", "+1.95.0", "-vV"], text=True).strip())
    frames = {f["start"]: f for f in eh_frame_records(t.raw)[1]}
    for slot, addr in GOT.items():
        if not (t.rel[slot] == addr and addr in frames):
            raise AssertionError()
    plt = 0x63f0a50
    if not (t.read(plt, 2) == b"\xff\x25"):
        raise AssertionError()
    with Path("artifacts/node/115/hl-node").open("rb") as file:
        elf = ELFFile(file)
        r, = [r for r in elf.get_section_by_name(".rela.plt").iter_relocations()
              if r["r_offset"] == plt+6+i32(t.read(plt, 6), 2)]
        if not (r["r_info_type"] == 7):
            raise AssertionError()
        if not (elf.get_section_by_name(".dynsym").get_symbol(r["r_info_sym"]).name == "_Unwind_Resume"):
            raise AssertionError()
    for n in ("00", "11"):
        p, q = unit(first, n), unit(second, n)
        if not (not p.samefile(q) and p.read_bytes() == q.read_bytes()):
            raise AssertionError()
        print("two equal objects", n, sha(p.read_bytes()))
    obj, other = state.Obj(unit(first, "00")), state.Obj(unit(first, "11"))
    cases = {}
    for a, size in SIZES.items():
        fn, = [f for f in obj.funcs if len(f[1]) == size and all(x in f[0] for x in
               ("10ValueState", "9Validator", "7Addressu", "18deserialize_struct" if a == READER else "13drop_in_place"))]
        cases[a] = fn
    records, bodies, bindings = [], b"", {}
    for a, (name, code, fields, _, _) in cases.items():
        size = len(code)
        if not (frames[a]["end"] == t.fde[a] == a+size):
            raise AssertionError()
        if not (t.sec[".text"][0] <= a < a+size <= t.sec[".text"][0]+t.sec[".text"][2]):
            raise AssertionError()
        print(hex(a), frames[a], name)
        for caller, call in CALLS[a]:
            if not (caller <= call <= frames[caller]["end"]-5):
                raise AssertionError()
            ins = t.read(call, 5)
            if not (ins[0] == 0xe8 and call+5+i32(ins, 1) == a):
                raise AssertionError()
            print("caller", hex(caller), hex(call), ins.hex())
        cfi, lsda = unwind(obj, cases[a], t, frames[a])
        counts, bad, _ = state.operand_check(t, obj, cases[a], a)
        if not (not bad):
            raise AssertionError(bad)
        print(counts)
        target = t.read(a, size)
        rels, refs = [], []
        for (x, k, sym, add), va in zip(fields, EDGES[a], strict=True):
            label = sym.name or obj.sections[sym["st_shndx"]].name
            if not (k in (2, 4, 9) and add == -4 and bindings.setdefault(label, va) == va):
                raise AssertionError()
            if not (va == a+x+4+i32(target, x)):
                raise AssertionError()
            resolved = GOT.get(va, va)
            if not ((k == 9) == (va in GOT)):
                raise AssertionError()
            if resolved not in frames and va != plt:
                if not (k == 2):
                    raise AssertionError()
                check_data(t, obj, other, sym, va)
            if va == DROP:
                if not (label == cases[DROP][0]):
                    raise AssertionError()
            if va == plt:
                if not (label == "_Unwind_Resume"):
                    raise AssertionError()
            if va in (0x2d71b70, 0x2d7c2b0):
                if not ("5L1Map" in label and ("7Addressu" if va == 0x2d71b70 else "9Validatoru") in label):
                    raise AssertionError()
            print(hex(x), k, add, hex(va), hex(resolved), label)
            rels.append(dict(offset=x, width=4, kind=k, addend=add))
            refs.append(dict(symbol=label, destination=va, resolved=resolved))
        spans = list(zip([0]+[x+4 for x, *_ in fields], [x for x, *_ in fields]+[size]))

        def matches(b):
            return (len(b) == size and all(b[l:r] == code[l:r] for l, r in spans)
                    and all(a+x+4+i32(b, x) == dest for (x, *_), dest in zip(fields, EDGES[a], strict=True)))

        if not (matches(target) and not matches(t.read(a+1, size))):
            raise AssertionError()
        if not (not matches(target[:-1]) and not matches(target+b"\0")):
            raise AssertionError()
        twins = [v for v in t.bylen[size] if matches(t.read(v, size))]
        if not (twins == [a]):
            raise AssertionError(twins)
        if a == READER:
            alt, = [f for f in obj.funcs if len(f[1]) == size and "10ValueState" in f[0] and "7NoVoter" in f[0]]
            masks = {o+j for o, *_ in alt[2] for j in range(4)}
            misses = sum(u != v and i not in masks for i, (u, v) in enumerate(zip(alt[1], target)))
            if not (misses == 234):
                raise AssertionError()
            print("same-length control", alt[0], sha(alt[1]), misses, "different outside its fields")
            x = fields[3][0]
            wrong = bytearray(target)
            struct.pack_into("<i", wrong, x, EDGES[a][4]-a-x-4)
        else:
            wrong = t.read(0x1888ac0, size)
        if not (compare(code, wrong, rels)["relocation_qualified"] and not matches(wrong)):
            raise AssertionError()
        for i in range(8*size):
            corrupt = bytearray(target)
            corrupt[i//8] ^= 1 << (i%8)
            if not (not matches(corrupt)):
                raise AssertionError()
        stats = compare(code, target, rels)
        if not (stats["relocation_qualified"]):
            raise AssertionError()
        print("Rejected alternate edge, shift, length +/-1 and", 8*size, "bit flips", stats)
        records.append(dict(start=a, end=a+size, frame=frames[a], callers=CALLS[a], symbol=name,
                            source_offset=len(bodies), source_body_sha256=sha(code),
                            target_body_sha256=sha(target), relocations=rels, references=refs,
                            cfi=cfi, lsda=lsda, comparison=stats))
        bodies += code
    info = json.dumps(dict(target_sha256=SHA, records=records), indent=2)+"\n"
    for name, data in [("census.json", info.encode()), ("bodies.bin", bodies)]:
        if "--write" in sys.argv:
            (PACKET/name).write_bytes(data)
        if not ((PACKET/name).read_bytes() == data):
            raise AssertionError()
        print(name, sha(data))


if __name__ == "__main__":
    main(*sys.argv[1:3])
