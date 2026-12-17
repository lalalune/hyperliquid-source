"""Offline #115 String writer reconstruction. Run from checkout root."""
import hashlib
import json
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")
P = Path(__file__).resolve().parent
W = P.parent
OUT = Path("work/astr")
OUT.mkdir(parents=True, exist_ok=True)
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
RUST = "59807616e1fa2540724bfbac14d7976d7e4a3860"
CHARS = [int(x, 16) for x in """
1456440 1457060 14fc980 1696990 16d6850 173d3c0 1745650 17a0750
17aa860 17b0a40 21f3630 2505e70 2a5de70 2b7bc30 2cef940 2f07280
3b82cb0 43ccf60 4592d30 473c660 474bf30 4eff3d0 59dbdf0
5bd7320 5bd8e90 5bdbc30""".split()]


def sha(data):
    return hashlib.sha256(data).hexdigest()


def probe(mixed):
    with tempfile.TemporaryDirectory(dir=OUT) as tmp:
        cmd = ["rustc", "+1.95.0", str(P / "probe.rs"), "-O", "-Clto=thin",
               "-Csave-temps"] + (["--cfg", "mixed"] if mixed else [])
        subprocess.run(cmd, cwd=tmp, check=True)
        obj, = Path(tmp).glob("probe.probe*.o")
        with obj.open("rb") as f:
            e = ELFFile(f)
            syms = e.get_section_by_name(".symtab")

            def rels(section):
                for r in section.iter_relocations():
                    s = syms.get_symbol(r["r_info_sym"])
                    name = s.name or e.get_section(s["st_shndx"]).name
                    yield r["r_offset"], r["r_info_type"], name, r["r_addend"]

            methods = []
            names = []
            helpers = set()
            for suffix in ("10write_char", "9write_str"):
                s, = [s for s in syms.iter_symbols() if s.name.endswith(suffix)
                      and "5alloc6string" in s.name and "3fmt5Write" in s.name]
                sec = e.get_section(s["st_shndx"])
                assert s["st_info"]["type"] == "STT_FUNC" and not s["st_value"]
                assert s["st_size"] == len(sec.data())
                names.append(sec.name)
                fields = []
                for off, kind, dest, add in rels(e.get_section_by_name(".rela" + sec.name)):
                    assert add == -4 and sec.data()[off:off+4] == bytes(4)
                    if kind == 4:
                        assert "7reserve21do_reserve_and_handle" in dest
                        helpers.add(dest)
                    else:
                        assert kind == 9 and dest == "memcpy"
                    fields.append((off, kind))
                methods.append((sec.data(), fields))
                print("source", mixed, s.name, s["st_size"], sha(sec.data()), fields)
            helper, = helpers
            assert any([(i, k, d, a) for i, k, d, a in rels(t) if d in names] ==
                       [(24, 1, names[1], 0), (32, 1, names[0], 0)]
                       for t in e.iter_sections() if t.name.startswith(".rela.data.rel.ro"))
            return methods, e.get_section_by_name(helper).data()


def place(method, va, reserve):
    src, fields = method
    out = bytearray(src)
    for off, kind in fields:
        dest = reserve if kind == 4 else memcpy
        struct.pack_into("<i", out, off, dest - 4 - (va + off))
    return bytes(out)


def body(va):
    # Decode .eh_frame_hdr's datarel/sdata4 index and actual zR FDE.
    fde = index[va]
    size, back, delta, n = struct.unpack_from("<IIiI", raw, fde)
    cie = fde + 4 - back
    assert size >= 12 and eh <= cie < fde < eh_end - size
    assert raw[cie+4:cie+17] == bytes.fromhex("00000000017a5200017810011b")
    assert fde + 8 + delta == va and text <= va < va+n <= text_end
    return raw[va-bias:va-bias+n]


def check_cfg(data, va, method, helper):
    ins = {i.address: i for i in md.disasm(data, va)}
    assert sum(i.size for i in ins.values()) == len(data)
    todo, reached, calls = [va], set(), []
    while todo:
        a = todo.pop()
        if a in reached:
            continue
        reached.add(a)
        i = ins[a]
        if i.group(cs.CS_GRP_JUMP):
            assert i.operands[0].type == cs.x86.X86_OP_IMM
            todo.append(i.operands[0].imm)
        if i.mnemonic == "call":
            op = i.operands[0]
            if op.type == cs.x86.X86_OP_IMM:
                assert op.imm == helper
                calls.append((a+1-va, 4))
            else:
                assert op.mem.base == cs.x86.X86_REG_RIP
                assert a+i.size+op.mem.disp == memcpy
                calls.append((a+2-va, 9))
        if i.mnemonic not in ("ret", "jmp"):
            todo.append(a+i.size)
    assert reached == set(ins) and sorted(calls) == method[1]


def shape(b, offsets):
    out = bytearray(b)
    for off in offsets:
        out[off:off+4] = bytes(4)
    return bytes(out)


raw = Path("artifacts/node/115/hl-node").read_bytes()
assert sha(raw) == SHA
assert json.loads((W/"RE-002-build-provenance/provenance-115.json").read_text())["sha256"] == SHA
assert json.loads((W/"RE-002-node115-vendor-inventory/inventory.json").read_text())["target"]["sha256"] == SHA
print("RE-002 #3929 node115", SHA, "python", sys.version.split()[0],
      "capstone", cs.__version__, "pyelftools", elftools.__version__)
version = subprocess.check_output(["rustc", "+1.95.0", "-Vv"]).decode()
assert RUST in version and "host: x86_64-unknown-linux-gnu" in version
print(version.strip())
lib = Path(subprocess.check_output(["rustc", "+1.95.0", "--print", "target-libdir"], text=True).strip())
rlib = lib/"liballoc-6e6df4ffe0af4d15.rlib"
assert sha(rlib.read_bytes()) == "74b8a1e7acb9cb7e505d2a212fab58be7691f138349ca5914c875b6efb843368"
print(rlib.name, sha(rlib.read_bytes()))
with open("artifacts/node/115/hl-node", "rb") as f:
    elf = ELFFile(f)
    sec = elf.get_section_by_name
    assert b"rustc version 1.95.0 (59807616e 2026-04-14)" in sec(".comment").data()
    assert b"LLD 22.1.2" in sec(".comment").data()
    assert f"/rustc/{RUST}/library/alloc/src/string.rs".encode() in raw
    text = sec(".text")["sh_addr"]
    bias = text - sec(".text")["sh_offset"]
    text_end = text + sec(".text")["sh_size"]
    eh = sec(".eh_frame")["sh_addr"]
    assert eh == sec(".eh_frame")["sh_offset"]
    eh_end = eh + sec(".eh_frame")["sh_size"]
    hdr = sec(".eh_frame_hdr")
    base = hdr["sh_addr"]
    data = hdr.data()
    assert data[:4] == bytes.fromhex("011b033b")
    index = {base+a: base+b for a,b in struct.iter_unpack("<ii", data[12:])}
    rel = {}
    got = []
    for r in sec(".rela.dyn").iter_relocations():
        if r["r_info_type"] == 8:
            rel[r["r_offset"]] = r["r_addend"]
        if r["r_info_type"] == 6 and sec(".dynsym").get_symbol(r["r_info_sym"]).name == "memcpy":
            got.append(r["r_offset"])
    memcpy, = got
    ro = sec(".data.rel.ro")
    ro_bias = ro["sh_addr"] - ro["sh_offset"]
    ro_start, ro_end = ro["sh_addr"], ro["sh_addr"] + ro["sh_size"]
print("memcpy GLOB_DAT", hex(memcpy))
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
small, short = probe(False)
large, generic = probe(True)

# Two byte-specialized reserve forms. Search every FDE of either size.
alt = W/"RE-011-alt-evm-decoders"
rec = json.loads((alt/"census.json").read_text())["windows"][0]
wide = (alt/"bodies.bin").read_bytes()[:123]
assert sha(wide) == rec["body_sha256"] and "do_reserve_and_handle" in rec["symbol"]
forms = {123: (wide, [r["offset"] for r in rec["relocations"]]),
         111: (short, [57, 91, 107])}
compatible = []
for a, fde in index.items():
    n, = struct.unpack_from("<I", raw, fde+12)
    if n in forms and text <= a < text_end:
        sample, offsets = forms[n]
        if shape(raw[a-bias:a-bias+n], offsets) == sample:
            assert shape(body(a), offsets) == sample
            compatible.append(a)
print("compatible small reserve", list(map(hex, compatible)))
# Full linked reserve references from sort-reverse, independent of writer fields.
prior = (W/"RE-002-node115-sort-reverse-link/linked-code.bin").read_bytes()
refs = [prior[o:o+142] for o in (852,1502,1928,2212,2354,5997,16969,252537)]
linked = bytearray()
before = count = controls = 0
for char in CHARS:
    slot, = [p for p, a in rel.items() if a == char and ro_start+32 <= p < ro_end-8]
    assert struct.unpack_from("<QQ", raw, slot-ro_bias-24) == (24,8)
    string = rel[slot-8]
    assert all(rel[slot+d] in index for d in (-32, 8))
    assert string == char + 272 and index.keys().isdisjoint(range(char+1,string))
    mixed = len(body(char)) == 270
    methods = large if mixed else small
    if mixed:
        # Read only the *other* method's call. Never use its prior linked prediction.
        anchor = body(string)
        off, = [o for o, kind in methods[1][1] if kind == 4]
        reserve = string+off+4+struct.unpack_from("<i", anchor, off)[0]
        helper = body(reserve)
        assert helper in refs or shape(helper, [73,107,123]) == generic
        assert place(methods[1], string, reserve) == anchor
        check_cfg(anchor, string, methods[1], reserve)
    else:
        reserve = min(compatible, key=lambda a: abs(a-char))
        helper = body(reserve)
        direct, *indirect = forms[len(helper)][1]
        grow = reserve + direct + 4 + struct.unpack_from("<i", helper, direct)[0]
        assert helper[direct-1] == 0xe8 and len(body(grow)) == {111:120, 123:206}[len(helper)]
        assert (grow + len(body(grow)) + 15) & ~15 == reserve
        for pos in indirect:
            assert helper[pos-2:pos] == b"\xff\x15"
            address = reserve + pos + 4 + struct.unpack_from("<i", helper, pos)[0]
            assert rel[address] == 0x141e264
        print("small helper edges", hex(grow), hex(address), hex(rel[address]))
    print("pair", hex(slot), hex(char), hex(string), "reserve", hex(reserve), len(body(reserve)))
    for va, method in zip((char,string), methods):
        if mixed and va == string:
            continue
        target = body(va)
        built = place(method, va, reserve)
        assert built == target, (hex(va), hex(reserve))
        check_cfg(target, va, method, reserve)
        # Damage a real operand while preserving the opcode and FDE extent.
        bad = bytearray(target)
        bad[method[1][-1][0]] ^= 1
        try:
            check_cfg(bytes(bad), va, method, reserve)
        except AssertionError:
            controls += 1
        else:
            raise ValueError("accepted damaged call")
        equal = sum(x == y for x,y in zip(method[0], target, strict=True))
        print("body", hex(va), len(linked), len(target), equal, sha(built))
        before += equal
        count += 1
        linked.extend(built)
print("FDEs", count, "unlinked", before, "placed", len(linked), "gain", len(linked)-before,
      "corrupt calls rejected", controls, "sha256", sha(linked))
assert controls == count == 31
assert linked == (P/"placed.bin").read_bytes()
(OUT/"placed.bin").write_bytes(linked)
