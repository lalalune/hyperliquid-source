"""RE-007 #3916. Compare the whole merge and its overflow edges, using static ELF only."""
# SPDX-License-Identifier: MIT
from hashlib import sha256
import json
from pathlib import Path
import re
import struct
import subprocess
import sys

import capstone

sys.path.insert(0, "tools")
from byte_progress import compare, compare_data
import unwind_compare_115 as u

if not __debug__:
    raise RuntimeError("assertions required")

HERE = Path(__file__).resolve().parent
FOUNDATION = Path("research/work-items/RE-001-node115-overflow-event-identity")
assert u.SHA256 == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
VA, END, FDE, CIE = 0x448b9d0, 0x448bc2c, 0xebd21c, 0xca6ed8
SLOT, EVENT = 0x64e4ea8, 0x4524e40
# Location, string VA, file, line. The former merge packet decoded these
# independently of the compiler invocation. All six events have kind zero.
SITES = (
    (0x648ba68, 0x43df4b, "l1/src/qtys/impl_ntl.rs", 26),
    (0x648bb70, 0x446e52, "l1/src/qtys/impl_sz.rs", 9),
    (0x648b9d8, 0x435910, "l1/src/qtys/mod.rs", 832),
    *((0x648b9c0, 0x435910, "l1/src/qtys/mod.rs", 834),) * 3,
)


def digest(b):
    return sha256(b).hexdigest()


def read(t, section, addr, size):
    start = t._offset(section, addr)
    assert t._offset(section, addr + size - 1) == start + size - 1
    return t.data[start:start+size]


def target(t):
    assert t.fdes[VA] == dict(start=VA, end=END, fde=FDE, cie=CIE, lsda=None)
    assert t.fdes[0x4205f50]["end"] == 0x42065c8
    # R12 is the source slot. Check its tag, RDI, RSI, RDX, ECX and E8.
    assert t.body(0x4206020, 8) == bytes.fromhex("4c8da42468010000")
    caller = t.body(0x42061e0, 45)
    assert caller[:-4] == bytes.fromhex(
        "83bc2468010000020f8468feffff488bac2438010000488dbc24280100004c89f64c89e28b4c245ce8")
    assert 0x420620d + struct.unpack_from("<i", caller, 41)[0] == VA
    dyn = t.secs[".rela.dyn"]
    entries = read(t, ".rela.dyn", dyn["address"], dyn["size"])
    dynamic = {a: (kind, add) for a, kind, add in struct.iter_unpack("<QQq", entries)}
    assert len(dynamic) * 24 == len(entries) and dynamic[SLOT] == (8, EVENT)
    assert read(t, ".got", SLOT, 8) == bytes(8)
    return t.body(VA, END - VA), dynamic


def reporter(t, folder):
    # Check the actual linked dependency symbol, not a no-op callback.
    ref = json.loads((FOUNDATION/"windows.json").read_bytes())
    assert ref["target_sha256"] == u.SHA256
    row, = (r for r in ref["records"] if r["start"] == EVENT)
    assert row["end"] == t.fdes[EVENT]["end"]
    archive = folder/"target/release/libnode115_overflow_event.rlib"
    matches = []
    for member in subprocess.check_output(["ar", "t", archive], text=True).splitlines():
        if not member.endswith(".o"):
            continue
        o = u.Object(subprocess.check_output(["ar", "p", archive, member]))
        for names, s, start, size in o.functions():
            for name in names:
                if name.startswith(row["symbol"]+"17h"):
                    matches.append((name, o, s, start, size))
    (name, o, s, start, size), = matches
    body = o.section(s)
    assert start == 0 and size == len(body) == row["end"] - EVENT == 369
    assert digest(body) == row["source_body_sha256"]
    captured = t.body(EVENT, size)
    assert digest(captured) == row["target_body_sha256"]
    fields = [dict(offset=k, width=4, kind=kind, addend=a)
              for k, (kind, _, a) in sorted(o.relocations(s).items())]
    assert fields == row["relocations"] and len(fields) == 26
    stats = compare(body, captured, fields)
    assert stats["relocation_qualified"] and not u.differences(o.frame(s, 0), t.frame(EVENT))
    # The crate disambiguator varies by checkout. Retain it while resolving
    # every external call, then export the stable symbol prefix from the pin.
    assert re.fullmatch(re.escape(row["symbol"]) + r"17h[0-9a-f]{16}E", name)
    return name, dict(name=row["symbol"], address=EVENT, slot=SLOT, source=digest(body),
                      target=digest(captured), comparison=stats, unwind_diff=[])


def location(t, dynamic, obj, index, site):
    address, path, filename, line = site
    _, _, section, pos, _ = obj.syms[index]
    loc = obj.section(section)
    assert not pos and obj.section_name(section).startswith(".data.rel.ro.")
    assert struct.unpack("<QQII", loc) == (0, len(filename), line, 1)
    (k, (kind, name, off)), = obj.relocations(section).items()
    assert (k, kind) == (0, 1)
    _, _, strings, base, _ = obj.syms[name]
    source = obj.section(strings)[base+off:base+off+len(filename)]
    assert source == filename.encode() == read(t, ".rodata", path, len(filename))
    field = dict(offset=0, width=8, kind=8, addend=path)
    score = compare_data(loc, read(t, ".data.rel.ro", address, 24), [field], dynamic, address)
    assert score["raw_equal"]
    return dict(address=address, file_address=path, file=filename, line=line, column=1,
                file_addend=off, source=loc.hex())


def unwind(t, obj, s):
    frame = obj.frame(s, 0)
    assert not u.differences(frame, t.frame(VA))
    i, lo, hi, (cie, info), back = obj._sites[s, 0]
    assert cie == t._record_bytes(CIE) and info["augmentation"] == "zR"
    raw = obj.section(i)[lo:hi]
    assert len(raw) == 76 and struct.unpack_from("<II", raw, 4) == (lo+4-back, 0)
    fields = obj.relocations(i)
    assert [k-lo for k in fields if lo <= k < hi] == [8]
    assert obj.place(fields[lo+8]) == (s, 0)
    placed = bytearray(raw)
    struct.pack_into("<Ii", placed, 4, FDE+4-CIE, VA-(FDE+8))
    assert placed == t._record_bytes(FDE)
    return bytes(placed), dict(address=FDE, size=len(raw), section=".eh_frame",
                               body_sha256=digest(placed), raw=raw.hex(), cie=CIE,
                               node_frame=t.frame(VA), object_frame=frame)


def link(code, fields):
    out = bytearray(code)
    for field in fields:
        k = field["offset"]
        assert code[k:k+4] == bytes(4)
        struct.pack_into("<i", out, k, field["destination"] + field["addend"] - (VA+k))
    return bytes(out)


def negative(t, path):
    obj = u.Object(path.read_bytes())
    (_, s, start, length), = [f for f in obj.functions() if "5merge17h" in f[0][0]]
    body = obj.section(s)
    assert start == 0 and length == len(body) == 620
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    ins = list(md.disasm(body, 0))
    adds = [i.address for i, j in zip(ins, ins[1:]) if i.mnemonic == "lea" and j.mnemonic == "sar"]
    assert len(adds) == 4
    diff = u.differences(obj.frame(s, 0), t.frame(VA))
    assert "range" in diff
    print("narrow signed saturation length mismatch", length, END-VA, digest(body), adds, diff)
    return dict(source_length=length, target_length=END-VA, source_body_sha256=digest(body),
                lea_before_sar=adds, unwind_diff=diff, source_hex=body.hex())


def build(t, raw, dynamic, dependency, path):
    full_name, helper = dependency
    obj = u.Object(path.read_bytes())
    (names, s, start, length), = [f for f in obj.functions() if "5merge17h" in f[0][0]]
    code = obj.section(s)
    assert start == 0 and length == len(code) == END - VA == len(raw)
    sites, fields = [], []
    relocs = sorted(obj.relocations(s).items())
    assert len(relocs) == 12
    for j, (k, (kind, index, add)) in enumerate(relocs):
        assert add == -4
        if j % 2 == 0:
            assert kind == 2 and code[k-3:k] == b"\x48\x8d\x35"
            loc = location(t, dynamic, obj, index, SITES[j//2])
            sites.append(loc)
            dest = loc["address"]
            symbol = f'{loc["file"]}:{loc["line"]}:1'
        else:
            assert kind == 9 and code[k-2:k] == b"\xff\x15"
            assert not obj.syms[index][2] and obj.symbol(index) == full_name
            symbol = helper["name"]
            dest = SLOT
        assert VA + k + 4 + struct.unpack_from("<i", raw, k)[0] == dest
        fields.append(dict(offset=k, width=4, kind=kind, symbol=symbol, destination=dest, addend=add))
    comparison = compare(code, raw, fields)
    assert comparison["raw_equal_bytes"] == 558 and comparison["equal_non_relocation_bytes"] == 556
    assert comparison["relocation_qualified"]
    placed = link(code, fields)
    assert placed == raw
    data, fde = unwind(t, obj, s)
    record = dict(start=VA, end=END, symbol=names[0], target_sha256=u.SHA256,
                  target_body_sha256=digest(raw), source_body_sha256=digest(code),
                  comparison=comparison, relocations=fields, locations=sites,
                  helper=helper, fde=fde)
    return code, placed, data, record


def decode(body):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    ins = {i.address: i for i in md.disasm(body, 0)}
    assert sum(i.size for i in ins.values()) == len(body) and len(ins) == 162
    assert all(i.operands[0].imm in ins for i in ins.values() if i.mnemonic.startswith("j"))
    assert [i.address for i in ins.values() if i.mnemonic == "call"] == [
        0x120, 0x14c, 0x19a, 0x1e1, 0x216, 0x24b]
    assert [i.address for i in ins.values() if i.mnemonic == "ret"] == [0x113]
    assert [i.mnemonic for i in ins.values() if i.mnemonic in ("jb", "jo")] == ["jb"]*2 + ["jo"]*4
    return ins


def flip(blob, off):
    bad = bytearray(blob)
    bad[off] ^= 1
    return bytes(bad)


def log_and_test(code, placed, fde, record):
    print("RE-007 #3916 risk node #115", u.SHA256, hex(VA), hex(END))
    print('python3 -B "$p/check.py" "$d"')
    print("source A/B", digest(code), record["comparison"])
    print("placed", digest(placed), "unwind", hex(FDE), len(fde), digest(fde))
    print("overflow_event", hex(EVENT), record["helper"]["source"], record["helper"]["comparison"])
    fields = record["relocations"]
    for f in fields:
        print("RELA", f["offset"], f["kind"], f["addend"], hex(f["destination"]), f["symbol"])
    print("offset object target target-instruction (relative to entry)")
    original = decode(code)
    for k, ins in decode(placed).items():
        assert ins.size == original[k].size
        print(f"{k:03x} {original[k].bytes.hex()} {ins.bytes.hex()} {ins.mnemonic} {ins.op_str}".rstrip())
    for off in (0x15, 0x2b, 0x4f, 0x5b, 0x6a, 0x73, 0x97, 0xa4, 0xfb, 0x113):
        assert not compare(flip(code, off), placed, fields)["relocation_qualified"]
        print("rejected object bit flip", hex(off))
    for field in fields:
        wrong = flip(placed, field["offset"])
        assert compare(code, wrong, fields)["relocation_qualified"] and link(code, fields) != wrong
    print("rejected 12 operand changes that pass masking")
    for off in (4, 8, 12, len(fde)-1):
        assert not compare_data(flip(fde, off), fde, [], {}, FDE)["raw_equal"]
        print("rejected FDE bit flip", off)


if __name__ == "__main__":
    folder = Path(sys.argv[1])
    t = u.load_target()
    raw, dynamic = target(t)
    helper = reporter(t, folder)
    a = build(t, raw, dynamic, helper, folder/"a.o")
    assert a == build(t, raw, dynamic, helper, folder/"b.o")
    code, placed, fde, record = a
    log_and_test(*a)
    record["negative"] = negative(t, folder/"narrow.o")
    for addr, file_addr, _, _ in dict.fromkeys(SITES):
        loc = read(t, ".data.rel.ro", addr, 24)
        try:
            compare_data(loc, loc, [dict(offset=0, kind=8, addend=file_addr+1)], dynamic, addr)
        except ValueError as exc:
            assert "authenticated .rela.dyn" in str(exc)
            print("rejected shifted filename pointer", hex(addr))
        else:
            raise AssertionError("bad filename pointer")
    for name, content in {"merge.bin": code, "placed.bin": placed, "fde.bin": fde,
                          "records.json": (json.dumps(record, indent=2, default=bytes.hex, sort_keys=True)+"\n").encode()}.items():
        if "--write" in sys.argv:
            (HERE/name).write_bytes(content)
        assert (HERE/name).read_bytes() == content, name
