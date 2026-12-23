"""RE-007 #3916. Static, offline replay from the repository root."""
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from struct import pack, unpack_from
from subprocess import check_output
from tempfile import TemporaryDirectory

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("run without -O")

SRC = Path("src/node115-risk-user-state-ntl")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
RUST = ["rustc", "+1.95.0", "--edition=2021", "-Copt-level=3", "-Coverflow-checks=yes"]
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True


def compile_pair(tmp):
    version = check_output(RUST[:2] + ["-V"], text=True).strip()
    assert version.startswith("rustc 1.95.0 (59807616e ")
    print("RE-007 #3916 node115", SHA, version, "capstone", cs.__version__, "elftools", elftools.__version__)
    lib = tmp / "libopaque.rlib"
    check_output(RUST + ["--crate-type=rlib", "--crate-name=opaque", "-Cembed-bitcode=no",
                         SRC / "opaque/lib.rs", "-o", lib])
    source = (SRC / "main.rs").read_bytes()
    assert sha256(source).hexdigest() == "da59e4bc6d6cf015518d3975620f66027e4c680319c3e10d7f3cdcf3a36965a4"
    key = b"#[inline(never)]\nfn position_ring_search"
    assert source.count(key) == 1
    variant = tmp / "main.rs"
    variant.write_bytes(source.replace(key, key.replace(b"never", b"always")))
    for path in (SRC / "main.rs", variant):
        out = tmp / "reader.o"
        check_output(RUST + ["--crate-type=bin", "--crate-name=recon", "-Crelocation-model=pie",
                             "-Ccodegen-units=1", "--emit=obj", "--extern", f"opaque={lib}", path, "-o", out])
        yield ELFFile(BytesIO(out.read_bytes()))
    checks = (SRC / "ring_checks.rs").read_text()
    variant.write_text(variant.read_text() + "\nmod checks {\n" + checks + "}\n")
    test = tmp / "checks"
    check_output(RUST + ["--test", "--extern", f"opaque={lib}", variant, "-o", test])
    result = check_output([test], text=True)
    assert "1 passed" in result
    print("Rust", next(line for line in result.splitlines() if "split_position_rows" in line))


def function(obj, name):
    [sym] = [s for s in obj.get_section_by_name(".symtab").iter_symbols()
             if name in s.name and s["st_info"]["type"] == "STT_FUNC"]
    section = obj.get_section(sym["st_shndx"])
    assert sym["st_value"] == 0 and sym["st_size"] == section.data_size
    return section


def relas(obj, section):
    rel = obj.get_section_by_name(".rela" + section.name)
    if rel is None:
        return
    assert obj.get_section(rel["sh_info"]).name == section.name
    for r in rel.iter_relocations():
        s = obj.get_section(rel["sh_link"]).get_symbol(r["r_info_sym"])
        yield (r["r_offset"], r["r_info_type"], r["r_addend"],
               s.name or obj.get_section(s["st_shndx"]).name)


def record(data, pos):
    n, = unpack_from("<I", data, pos)
    assert 0 < n < 1024
    return data[pos:pos + n + 4]


def same(label, expected, actual):
    if expected != actual:
        raise ValueError(label)


def reject(label, expected, actual, offset):
    bad = bytearray(actual)
    bad[offset] ^= 1
    try:
        same(label, expected, bad)
    except ValueError:
        print("rejected", label, hex(offset))
        return
    raise AssertionError(label)


def cfg(code, va, rows):
    ins = {i.address: i for i in MD.disasm(code, va)}
    assert sum(i.size for i in ins.values()) == len(code)
    assert all(va + r["pc"] in ins for r in rows)
    saved = ["rbp", "r15", "r14", "r13", "r12", "rbx"] if len(code) == 626 else []
    assert [i.op_str for i in ins.values() if i.mnemonic == "push"] == saved
    assert [i.op_str for i in ins.values() if i.mnemonic == "pop"] == saved[::-1]
    pending = [(va, 8)]
    seen = {}
    calls = []
    while pending:
        pc, depth = pending.pop()
        if pc in seen:
            assert seen[pc] == depth
            continue
        seen[pc] = depth
        i = ins[pc]
        rule = next(r for r in reversed(rows) if r["pc"] <= pc - va)
        assert (rule["cfa"].reg, rule["cfa"].offset) == (7, depth)
        if i.group(cs.CS_GRP_JUMP):
            assert i.operands[0].imm in ins
            pending.append((i.operands[0].imm, depth))
        if i.mnemonic in ("push", "pop"):
            depth += 8 if i.mnemonic == "push" else -8
        if i.mnemonic in ("sub", "add") and i.op_str.startswith("rsp,"):
            depth += i.operands[1].imm * (1 if i.mnemonic == "sub" else -1)
        if i.mnemonic == "ret":
            assert depth == 8
        elif i.mnemonic != "jmp" and pc + i.size < va + len(code):
            pending.append((pc + i.size, depth))
        if i.mnemonic == "call":
            calls.append(pc)
            assert depth == 192
            assert all(rule[k].type == "OFFSET" for k in (16, 6, 15, 14, 13, 12, 3))
            assert [rule[k].arg for k in (16, 6, 15, 14, 13, 12, 3)] == list(range(-8, -57, -8))
        if i.mnemonic in ("call", "ret") or i.op_str.startswith("rsp,"):
            print(hex(pc), i.bytes.hex(), i.mnemonic, i.op_str, "CFA=rsp+", rule["cfa"].offset)
    assert len(seen) == len(ins)
    assert len(calls) == (7 if saved else 0)
    print("instructions", len(ins), "visited", len(seen), "CFA rows", len(rows), "calls", len(calls))
    return ins


def run(tmp):
    data = Path("artifacts/node/115/hl-node").read_bytes()
    assert sha256(data).hexdigest() == SHA
    target = ELFFile(BytesIO(data))
    original, obj = compile_pair(tmp)
    assert target["e_machine"] == obj["e_machine"] == "EM_X86_64"
    old = function(original, "position_ring_search")
    reader = function(obj, "user_state_net_ntl")
    search = function(obj, "binary_search_by")
    assert reader.data() == function(original, "user_state_net_ntl").data()
    assert old.data_size == 286 and not list(relas(original, old))
    print("original wrapper extent mismatch, no RELA", old.data_size, old.data().hex())
    text = target.get_section_by_name(".text")
    eh = target.get_section_by_name(".eh_frame")
    hdr = target.get_section_by_name(".eh_frame_hdr")
    frame = obj.get_section_by_name(".eh_frame")
    frames = obj.get_dwarf_info().EH_CFI_entries()
    h, e, t = hdr["sh_addr"], eh["sh_addr"], text["sh_addr"]
    assert data[h:h+4] == bytes.fromhex("011b033b")
    assert h + 4 + unpack_from("<i", data, h+4)[0] == e
    assert hdr["sh_offset"] == h and eh["sh_offset"] == e
    cie = record(frame.data(), 0)
    same("shared CIE", cie, record(data, e))
    print("shared CIE", hex(e), cie.hex())

    def peer(index):
        a, b = unpack_from("<ii", data, h + 12 + index * 8)
        start, addr = h + a, h + b
        raw = record(data, addr)
        delta, size = unpack_from("<iI", raw, 8)
        assert addr + 8 + delta == start
        return start, start + size, addr, addr + len(raw)

    # Predict code from the preceding PC range and unwind placement from
    # physically adjacent records of the same CIE, before reading scored rows.
    for section, index, left in [(search, 83598, 83597), (reader, 66440, 66438)]:
        va = (peer(index - 1)[1] + 15) & ~15
        _, _, prev, addr = peer(left)
        right, _, after, _ = peer(index + 1)
        assert prev + 4 - unpack_from("<I", data, prev+4)[0] == e
        assert after + 4 - unpack_from("<I", data, after+4)[0] == e
        code = section.data()
        assert (va + len(code) + 15) & ~15 == right
        [rel] = [r for r in relas(obj, frame) if r[3] == section.name]
        off, kind, addend, name = rel
        assert (kind, addend) == (2, 0)
        raw = record(frame.data(), off - 8)
        assert addr + len(raw) == after
        assert unpack_from("<IiI", raw, 4) == (off-4, 0, len(code))
        predicted = raw[:4] + pack("<Ii", addr+4-e, va+addend-(addr+8)) + raw[12:]
        header = pack("<ii", va-h, addr-h)
        pos = h + 12 + 8 * index
        captured = record(data, addr)
        same("FDE", predicted, captured)
        same("header", header, data[pos:pos+8])
        print(name, hex(va), "code", code.hex())
        print("frame RELA", hex(off), kind, addend, "object", raw.hex())
        print("peer interval", hex(prev), hex(after), "FDE", hex(addr), predicted.hex(),
              "raw equal", sum(x == y for x, y in zip(raw, captured)), "/", len(raw),
              "header", hex(pos), header.hex())
        reject("CFA offset" if section is reader else "PC range", predicted, captured,
               19 if section is reader else 12)
        reject("header pointer", header, data[pos:pos+8], 4)
        [fde] = [f for f in frames if f.offset == off - 8]
        offset = va - t + text["sh_offset"]
        actual = data[offset:offset+len(code)]
        ins = cfg(actual, va, fde.get_decoded().table)
        fields = list(relas(obj, section))
        diffs = {i for i, (a, b) in enumerate(zip(code, actual)) if a != b}
        print("text raw equal", len(code)-len(diffs), "/", len(code), "RELA", len(fields))
        if section is search:
            assert not fields and not diffs
            search_va = va
            reject("search branch", code, actual, 9)
            continue
        assert len(fields) == 14 and len(diffs) == 55
        covered = set()
        for p, typ, add, sym in fields:
            assert typ in (2, 4, 9) and add == -4 and code[p:p+4] == bytes(4)
            covered.update(range(p, p+4))
            dest = va+p-add+unpack_from("<i", actual, p)[0]
            print("text RELA", hex(p), typ, add, sym, "observed", hex(dest))
        assert diffs <= covered
        [(p, _, add, _)] = [r for r in fields if r[1] == 4 and r[3] == search.name]
        call = ins[va+p-1]
        assert call.mnemonic == "call" and call.operands[0].imm == search_va
        expected = pack("<i", search_va + add - (va+p))
        same("PLT32", expected, actual[p:p+4])
        reject("PLT32", expected, actual[p:p+4], 0)
        print("direct edge", hex(call.address), "->", hex(search_va), expected.hex())


if __name__ == "__main__":
    with TemporaryDirectory(dir="work") as directory:
        run(Path(directory))
