"""Run from repository root, offline. Pass the pinned .crate for compiler replay."""
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tarfile
import tempfile

import capstone
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("assertions required")

HERE = Path(__file__).resolve().parent
WAVE = HERE.parent / "RE-002-node115-rust-vendor-wave5-census"
NODE = Path("artifacts/node/115/hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CRATE = "413ee7dfc52ee1a4949ceeb7dbc8a33f2d6c088194d9f922fb8318faf1f01186"
START, PANIC, HELPER = 0x5c265a0, 0x5c29af1, 0x5c75b60
SYMBOL = "_RINvNtCsjrHSEGnQ3l9_3std9panicking11begin_panicReEB4_"
PATH = b"/home/ubuntu/hl/code_Mainnet/z_vendor/itertools-0.13.0/src/zip_eq_impl.rs"
MSG = b"itertools: .zip_eq() reached end of one iterator before the other"
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def frame(elf, addr, cie, start, size):
    sec = elf.get_section_by_name(".eh_frame")
    length, back, delta, span = struct.unpack_from("<IIiI", sec.data(), addr - sec["sh_addr"])
    assert length >= 12 and addr + 4 - back == cie
    assert addr + 8 + delta == start and span == size
    text = elf.get_section_by_name(".text")
    off = start - text["sh_addr"]
    assert 0 <= off <= text["sh_size"] - span
    elf.stream.seek(text["sh_offset"] + off)
    data = elf.stream.read(span)
    print("FDE", hex(addr), hex(start), span, sha(data))
    return data


def cfg(body):
    ins = {a: m + " " + o for a, _, m, o in md.disasm_lite(body, START)}
    def block(a, end, expected):
        actual = [v for k, v in ins.items() if a <= k < end]
        assert a in ins and end in ins and actual == expected.split("|"), (hex(a), actual)
    first = "mov rbx, qword ptr [rsi]|cmp rbx, qword ptr [rsi + 8]|je 0x5c29a4c"
    block(0x5c265b9, 0x5c265da, first + "|movabs r15, 0xb85045b68181585d|mov qword ptr [rsp + 0x218], rsi|jmp 0x5c2661b")
    block(0x5c2660e, 0x5c2661b, first)
    block(0x5c2661b, 0x5c2663b,
          "lea rax, [rbx + 0x48]|mov qword ptr [rsi], rax|mov rcx, qword ptr [rsi + 0x10]|"
          "cmp rcx, qword ptr [rsi + 0x18]|je 0x5c29af1|lea rax, [rcx + 0x88]|mov qword ptr [rsi + 0x10], rax")
    block(0x5c26654, 0x5c2665d, "cmp byte ptr [rcx + 0x80], 0|jne 0x5c2660e")
    block(0x5c29a4c, 0x5c29a66,
          "mov rax, qword ptr [rsi + 0x10]|cmp rax, qword ptr [rsi + 0x18]|jne 0x5c29ae7|"
          "mov rax, qword ptr [rsp + 0x238]|mov byte ptr [rax + 0x40], 2")
    block(0x5c29ae7, PANIC, "add rax, 0x88|mov qword ptr [rsi + 0x10], rax")
    return ins


def endpoints(code, rel, ro, loc):
    assert code[:3] == b'\x48\x8d\x3d' and code[7:10] == b'\x48\x8d\x15'
    assert code[14:21] == b'\xbe\x41\0\0\0\xff\x15'
    msg, site, slot = [PANIC + p + 4 + struct.unpack_from("<i", code, p)[0] for p in (3, 10, 21)]
    assert (msg, site, slot) == (0x9425a0, 0x64c0178, 0x64e0d10)
    assert rel[site] == 0x44610d and rel[slot] == HELPER
    assert ro(msg, 65) == MSG and ro(rel[site], 73) == PATH
    assert loc == struct.pack("<QII", 73, 49, 17)


def rejected(label, check, *args):
    try:
        check(*args)
    except AssertionError:
        print("rejected", label)
        return
    raise AssertionError("control accepted " + label)


def target():
    assert sha(NODE.read_bytes()) == SHA
    print("RE-002 #3929 node115", SHA, "capstone", capstone.__version__, "pyelftools", elftools.__version__)
    with NODE.open("rb") as f:
        elf = ELFFile(f)
        assert elf["e_machine"] == "EM_X86_64"
        body = frame(elf, 0x13ca0b8, 0x103d604, START, 13718)
        helper = frame(elf, 0xfe0f9c, 0xca6ed8, HELPER, 32)
        rel = {a: v for a, t, v in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data()) if t == 8}
        def read(name, a, n):
            sec = elf.get_section_by_name(name)
            off = a - sec["sh_addr"]
            assert 0 <= off <= sec["sh_size"] - n
            f.seek(sec["sh_offset"] + off)
            return f.read(n)
        def ro(a, n):
            return read(".rodata", a, n)
        loc = read(".data.rel.ro", 0x64c0180, 16)
        code = body[PANIC-START:PANIC-START+25]
        ins = cfg(body)
        endpoints(code, rel, ro, loc)
        print("entry/retry -> +72,+136 pair or tag 2; mismatch edges 0x5c2662a -> 0x5c29af1 and 0x5c29a54 -> 0x5c29ae7 -> 0x5c29af1")
        print("target", code.hex(), MSG.decode(), PATH.decode(), "49:17")
        print("0x64c0178 -> 0x44610d, 0x64e0d10 -> 0x5c75b60")
        bad = bytearray(body)
        bad[0x5c2662b-START] ^= 1
        rejected("JE changed to JNE", cfg, bad)
        rejected("GOT addend +1", endpoints, code, {**rel, 0x64e0d10: HELPER+1}, ro, loc)
    rows = json.loads(Path("research/catalogue/byte-coverage.json").read_bytes())["windows"]
    h = next(x for x in rows if x["start"] == HELPER)
    assert h["raw_equal"] and SYMBOL in h["label"] and sha(helper) == h["target_body_sha256"]
    r = next(x for x in json.loads((WAVE/"census.json").read_bytes())["records"] if x["start"] == START)
    off = r["source_offset"]
    src = (WAVE/"bodies.bin").read_bytes()[off:off+len(body)]
    assert sha(body) == r["target_body_sha256"] and sha(src) == r["source_body_sha256"]
    mask = {i for x in r["relocations"] for i in range(x["offset"], x["offset"]+x["width"])}
    diff = {i for i, (a, b) in enumerate(zip(src, body)) if a != b}
    assert diff <= mask and (len(diff), len(mask)) == (193, 232)
    fields = [(x["offset"]+START-PANIC, x["kind"], x["width"], x["addend"]) for x in r["relocations"]
              if PANIC <= x["offset"]+START < PANIC+25]
    assert fields == [(3, 2, 4, -4), (10, 2, 4, -4), (21, 9, 4, -4)]
    print("wave5 raw differences", len(diff), "masked bytes", len(mask), "outside", len(diff-mask), "local", fields)
    return code, src[PANIC-START:PANIC-START+25], ins


def compare_steps(step, ins):
    probe = {a: m + " " + o for a, _, m, o in md.disasm_lite(step, 0)}
    # Compare straight-line pieces with local register names and branch labels.
    def piece(lo, hi, base, end, regs, edge=None):
        left = [v for a,v in probe.items() if lo <= a < hi]
        right = [v for a,v in ins.items() if base <= a < end]
        for i, line in enumerate(left):
            line = line.replace("rdi", "rsi")
            for old, new in regs:
                line = line.replace(old, new)
            left[i] = line
        if edge:
            assert left[-1].endswith(" " + hex(edge))
            left[-1] = left[-1].split()[0]
            right[-1] = right[-1].split()[0]
        assert left == right, (left, right)
    piece(0, 9, 0x5c2660e, 0x5c2661b, [("rax","rbx")], 0x26)
    piece(9, 26, 0x5c2661b, 0x5c26630, [("rax","rbx"),("rcx","rax"),("rdx","rcx")], 0x3f)
    piece(26, 37, 0x5c26630, 0x5c2663b, [("rcx","rax"),("rdx","rcx")])
    piece(38, 48, 0x5c29a4c, 0x5c29a5a, [], 0x35)
    piece(53, 63, 0x5c29ae7, PANIC, [])
    assert probe[63] == "push rax" and 64 in probe
    print("5 cursor blocks agree after register and edge mapping")


def replay(archive, code, wave, ins):
    assert sha(archive.read_bytes()) == CRATE
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        root = Path(tmp)
        src = root/"src"
        src.mkdir()
        with tarfile.open(archive) as t:
            for name in ("zip_eq_impl.rs", "size_hint.rs"):
                (src/name).write_bytes(t.extractfile("itertools-0.13.0/src/"+name).read())
        (src/"probe.rs").write_bytes((HERE/"probe.rs").read_bytes())
        cmd = ["rustc", "+1.95.0", "--edition=2018", "-O", "--crate-type", "lib", "--emit=obj", "src/probe.rs"]
        print("archive", CRATE, subprocess.check_output(cmd[:2]+["-V"], text=True).strip())
        print(*cmd)
        subprocess.run(cmd, cwd=root, check=True)
        with (root/"probe.o").open("rb") as f:
            obj = ELFFile(f)
            def refs(name):
                sec = obj.get_section_by_name(".rela"+name)
                syms = obj.get_section(sec["sh_link"])
                for x in sec.iter_relocations():
                    sym = syms.get_symbol(x["r_info_sym"])
                    assert sym["st_value"] == 0
                    yield x["r_offset"], x["r_info_type"], x["r_addend"], sym
            a, b, c = list(refs(".text.step"))
            assert [v[:3] for v in (a,b,c)] == [(67,2,-4),(74,2,-4),(85,9,-4)]
            assert c[3].name == SYMBOL
            assert obj.get_section(a[3]["st_shndx"]).data() == MSG
            site = obj.get_section(b[3]["st_shndx"])
            (path,) = refs(site.name)
            assert path[:3] == (0,1,0)
            name = obj.get_section(path[3]["st_shndx"]).data().split(b'\0')[0]
            assert name == b"src/zip_eq_impl.rs" and PATH.endswith(b"/"+name)
            assert site.data()[8:] == struct.pack("<QII", len(name), 49, 17)
            step = obj.get_section_by_name(".text.step").data()
            print("step", step.hex())
            compare_steps(step, ins)
            print("source", name.decode(), "49:17", SYMBOL)
            assert step[64:] == wave
            diff = [i for i,(x,y) in enumerate(zip(code,wave)) if x != y]
            assert all(i in [3,4,5,6,10,11,12,13,21,22,23,24] for i in diff)
            print("panic object == wave5 25/25; target raw differences", diff, "unmasked equal 13/13")


if __name__ == "__main__":
    code, wave, ins = target()
    if len(sys.argv) == 2:
        replay(Path(sys.argv[1]), code, wave, ins)
    else:
        print("target only, supply .crate for compiler replay")
