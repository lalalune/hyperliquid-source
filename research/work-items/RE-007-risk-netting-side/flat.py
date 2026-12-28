"""Node #115 netting transition. Follow the complete zero-delta return path."""
from contextlib import redirect_stdout
from io import BytesIO, StringIO
from pathlib import Path
import struct
import subprocess
import tempfile

from elftools.elf.elffile import ELFFile

import reader
import path
from joined import A, MOVE, P, RUST, decode, dependencies, elf, need, uw
from share import FIELDS

HERE = Path(__file__).parent
ENTRY, COPY, RETURN, NATIVE = 0x17, 0x181, 0x68f, 0x943
END = 0x1ae


def source(root):
    src = reader.source(root)
    math = root / "math.rs"
    helpers = math.read_text(encoding="utf-8").split("#[inline(always)]\nfn allocate")[0]
    math.write_text(helpers + (P/"share.rs").read_text(encoding="utf-8") + (HERE/"close.rs").read_text(encoding="utf-8"), encoding="utf-8")
    return src


def build(root, deps):
    src = source(root)
    subprocess.run(RUST + deps + [src, "--out-dir", root], check=True)
    rows, _ = reader.bind_archive(root/"libside.a")
    need(len(rows[A][1]) == 776 and rows[A][2][5]["symbol"] == rows[MOVE][0], "transition edge")
    return rows[MOVE]


def unwind(f, g):
    need((f["range"], g["range"]) == (3333, 3317), "extents")
    for key in ("cie", "personality", "lsda", "sites", "types", "filters"):
        need(f[key] == g[key], key)
    need(f["lsda"] is None and not f["personality"], "exception data")
    # CIE code alignment 1. The prologue advances to PC 14, where
    # DW_CFA_def_cfa_offset is 128 after six pushes and sub rsp,72.
    need(f["cie"][12] == 1, "code alignment")
    prefix = bytes.fromhex("00410e10420e18420e20420e28420e30410e38440e800183078c068d058e048f038602")
    restore = bytes.fromhex("0e38410e30420e28420e20420e18420e10410e08410e8001")
    for data, epilogue in [(f["cfa"], RETURN), (g["cfa"], NATIVE)]:
        k = len(prefix)
        need(data[:k] == prefix and data[k] == 3, "advance_loc2")
        advance, = struct.unpack_from("<H", data, k+1)
        need(14 + advance == epilogue + 7, "after add rsp")
        need(data[k+3:].rstrip(b"\0") == restore, "restore and padding")
        print("CFA", data.hex(), "restore PC", hex(14+advance), "nops", len(data)-k-3-len(restore))


def zero(code, raw):
    # Follow the taken JE and the copy's JMP. Validate each path
    # independently, including the local branch operand at its own PC.
    x, y = decode(code), decode(raw)
    for ops, end in [(x, RETURN), (y, NATIVE)]:
        need(ops[0xe].op_str == "rcx, rcx" and ops[0xe].mnemonic == "test", "delta")
        need(ops[0x11].mnemonic == "je" and ops[0x11].operands[0].imm == COPY, "zero")
        need(ops[0x1a9].mnemonic == "jmp" and ops[0x1a9].operands[0].imm == end, "epilogue")
        need(ops[0x1a5].op_str == "qword ptr [rdi + 0x40], r8" and ops[end+17].mnemonic == "ret", "return")

    def same(candidate):
        return (candidate[:ENTRY] == code[:ENTRY] and
                candidate[COPY:0x1aa] == code[COPY:0x1aa] and
                END + struct.unpack_from("<i", candidate, 0x1aa)[0] == NATIVE and
                candidate[NATIVE:NATIVE+18] == code[RETURN:RETURN+18])

    need(same(raw), "path")
    for i in [*range(ENTRY), *range(COPY, END), *range(NATIVE, NATIVE+18)]:
        bad = bytearray(raw)
        bad[i] ^= 1
        need(not same(bad), "mutation")
    for pos, native, size in [(0, 0, ENTRY), (COPY, COPY, END-COPY), (RETURN, NATIVE, 18)]:
        local, target = code[pos:pos+size], raw[native:native+size]
        print("path", hex(pos), hex(MOVE+native), size, "raw", sum(a == b for a, b in zip(local, target)),
              local.hex(), target.hex())
    print("86 path mutations rejected")


def prefix(data, code, refs, raw, t):
    x, y = decode(code), decode(raw)
    obj = ELFFile(BytesIO(data))
    source = [r for r in refs if r["offset"] < END]
    need(len(source) == 4, "four fields")
    for r, (_, pc, va, size) in zip(source, FIELDS[:4], strict=True):
        sym, = obj.get_section_by_name(".symtab").get_symbol_by_name(r["symbol"])
        payload = obj.get_section(sym["st_shndx"]).data()[sym["st_value"]:][:size]
        need(payload == elf.rodata(t, va, size), "constant")
        i = y[pc-MOVE]
        off = r["offset"]
        need((r["kind"], r["width"], r["addend"], off) == (2, 4, -4, pc-MOVE+i.size-4), "PC32")
        need(pc+i.size+struct.unpack_from("<i", raw, off)[0] == va and not any(code[off:off+4]), "address")
        print("constant", hex(off), hex(va), payload.hex())
    # A MOV and JO trade places. Neither MOV changes flags.
    need(x[0x2d].bytes == y[0x33].bytes and x[0x2d].op_str == "r15, r14", "move order")
    for i, j in [(p, 0x2d if p == 0x30 else p) for p in x if p < END and x[p].mnemonic.startswith("j")]:
        a, b = x[i], y[j]
        need(a.mnemonic == b.mnemonic and a.size == b.size, "branch")
        left, right = a.operands[0].imm, b.operands[0].imm
        need(left in x and right in y, "boundary")
        print("branch", hex(i), hex(MOVE+j), a.mnemonic, hex(left), hex(MOVE+right))
    for off, ins in x.items():
        if off >= END or off == 0x2d or ins.mnemonic.startswith("j"):
            continue
        other = y[off]
        if "rip" in ins.op_str:
            need(ins.bytes[:-4] == other.bytes[:-4], "constant load")
        else:
            need(ins.bytes == other.bytes, "unchanged instruction")
    print("prefix raw", sum(a == b for a, b in zip(code[:END], raw[:END])), "of", END)


def main():
    t, node = elf.Target(), uw.load_target()
    print("RE-007 #3916 node #115", elf.TARGET_SHA256)
    raw = t.read(MOVE, t.fde_extent(MOVE))
    deps = dependencies()
    print(*RUST)
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        root = Path(tmp)
        first = build(root/"first", deps)
        need(first[:4] == build(root/"second", deps)[:4], "repeat")
        _, code, refs, frame, data = first
        need(len(code) == 3333 and len(refs) == 58 and len(raw) == 3317, "unmatched")
        print("unmatched", hex(MOVE), len(code), len(raw), len(refs))
        print("object", code.hex())
        print("target", raw.hex())
        unwind(frame, node.frame(MOVE))
        zero(code, raw)
        prefix(data, code, refs, raw, t)
        src = source(root/"probe")
        src.write_text(src.read_text(encoding="utf-8").replace("unsafe { out(k, loc) }", 'panic!("unexpected alert")') +
                       "\nfn main() { math::check_zero(); }\n", encoding="utf-8")
        probe = root/"test"
        command = RUST[:2] + RUST[3:-2] + ["--cfg", "zero_probe"]
        print(*command, "side.rs <locked dependencies> -o <tmp>/test")
        subprocess.run(command + [src] + deps + ["-o", probe], check=True)
        subprocess.run([probe], check=True)
        print("90 zero cases and two nonzero controls passed")
    transcript = StringIO()
    with redirect_stdout(transcript):
        path.main(source)
    need(transcript.getvalue() == (P/"path.log").read_text(encoding="utf-8"), "composed rules")
    print("path.log reproduced", elf.sha(transcript.getvalue().encode()))


if __name__ == "__main__":
    main()
