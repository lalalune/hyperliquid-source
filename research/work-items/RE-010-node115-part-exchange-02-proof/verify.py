"""Static #115 caller placement and JSON key differential. Run from repo root."""
from hashlib import sha256
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone as cs

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import sections
from fde_extents import fde_extents

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
READERS = HERE.parent / "RE-002-node115-serde-json-variant-link"
VISITORS = HERE.parent / "RE-010-i3919-exchange-remaining-relocations"
BASE = HERE.parent / "RE-002-node115-serde-enum-reader-placements"
STARTS = [0x1deba10, 0x1e21fc0, 0x3f7f820, 0x3fbb170]
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True


def digest(data):
    return sha256(data).hexdigest()


def read(path, expected):
    data = path.read_bytes()
    if digest(data) != expected:
        raise ValueError(path)
    return data


def decode(data, start):
    ins = {i.address - start: i for i in MD.disasm(data, start)}
    assert sum(i.size for i in ins.values()) == len(data)
    return ins


def check_cfg(ins, length):
    pending, reached = [0], set()
    while pending:
        off = pending.pop()
        if off in reached:
            continue
        reached.add(off)
        i = ins[off]
        if i.group(cs.CS_GRP_JUMP):
            assert i.operands[0].type == cs.CS_OP_IMM
            pending.append(i.operands[0].imm - ins[0].address)
        if i.mnemonic not in ("jmp", "ret") and off + i.size < length:
            pending.append(off + i.size)
    assert reached == set(ins)
    last = ins[max(ins)]
    assert last.mnemonic in ("jmp", "call")
    print("CFG", len(reached), "instructions, final", last.mnemonic)


def probe():
    crate = ROOT / "src/node115-abstraction-kind-decoder/src/lib.rs"
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        lib = Path(tmp) / "libdecoder.rlib"
        exe = Path(tmp) / "probe"
        rust = ["rustc", "+1.95.0", "--edition=2021", "-O"]
        subprocess.run(rust + ["--crate-name=node115_abstraction_kind_decoder",
                              "--crate-type=rlib", crate, "-o", lib], check=True)
        subprocess.run(rust + [HERE / "probe.rs", "--extern",
                              f"node115_abstraction_kind_decoder={lib}", "-o", exe], check=True)
        return subprocess.check_output([exe], text=True).splitlines()


def delimiter(ins, observed):
    def operand(off, mnemonic):
        i = ins[off]
        assert i.mnemonic == mnemonic
        print(hex(i.address), i.bytes.hex(), mnemonic, i.op_str)
        return i.operands[-1].imm

    mask = operand(0x30, "movabs")
    assert operand(0xb4, "cmp") == 1
    assert operand(0xb9, "je") == ins[0x16f].address
    assert operand(0xca, "jae") == ins[0xff].address
    limit = operand(0xdf, "cmp")
    assert operand(0xe3, "ja") == ins[0x158].address
    operand(0xe5, "bt")
    assert ins[0xe5].op_str == "r12, rdi"
    assert operand(0xe9, "jae") == ins[0x11b].address
    assert operand(0xfd, "jne") == ins[0xda].address
    eof = operand(0xff, "mov")
    colon = operand(0x11b, "cmp")
    assert operand(0x11f, "jne") == ins[0x158].address
    wrong = operand(0x158, "mov")
    for off in (0xeb, 0x126):
        operand(off, "mov")
        assert ins[off].op_str == "qword ptr [r14 + 0x28], rax"
    assert ins[0x12a].op_str == "byte ptr [rbx], cl"
    assert operand(0x116, "mov") == 7
    expected = []
    names = "Perp Spot Token Pdi ActivateDexAbstraction ActivateUnifiedAccount AllBoleTokens perp"
    for tag, name in enumerate(names.split()):
        for byte in range(257):
            data = [32] if byte == 256 else [32, byte, 58, 120]
            n, status = 0, "unknown"
            if tag < 7:
                for b in data:
                    if b <= limit and mask & (1 << b):
                        n += 1
                        continue
                    status = f"err{wrong}"
                    if b <= limit and b == colon:
                        n += 1
                        status = f"ok{tag}"
                    break
                else:
                    status = f"err{eof}"
            expected.append(f"{name} {byte} {status} {n}")
    assert expected == observed
    print("Rust status + consumed bytes", len(expected), "matched")


def main():
    if not __debug__:
        raise SystemExit("run without -O")
    node = read(ROOT / "artifacts/node/115/hl-node", TARGET)
    print("RE-010 #3919", TARGET, sys.version.split()[0], cs.__version__)
    text, = [s for s in sections(node) if s["name"] == ".text"]
    shift = text["offset"] - text["address"]
    frames = {r["start"]: r["end"] for r in fde_extents(node)[1] if r["section"] == ".text"}
    base = json.loads(read(BASE / "comparison.json",
        "25a3db406c09aab1bfe7731bb990569e3156badafadb5d0c9ea7f52f70f2aab4"))
    readers = json.loads(read(READERS / "partial-comparison.json",
        "9d6ceef3dd6cf73c2a064531ee2c60856ad21d8307e627149c98737b028262f9"))
    archive = read(READERS / "partial-code.bin",
        "9584c070676d677da44a07edd7ba28c9ff2ff4468754561c0c38f4727510e3ec")
    visits = json.loads(read(VISITORS / "comparison.json",
        "352974f2e8b6a6b00c582aa83117cd903d64f32788f8ac4b8d2ae57a35b32ada"))
    placed = read(VISITORS / "placed.bin",
        "027ddc13f9baf8d33511dfdbce1a85c144cd1838acf5be853edf7a37ddd0449d")
    assert base["target_sha256"] == readers["target_sha256"] == visits["target"]["sha256"] == TARGET
    errors = {}
    for v in visits["records"]:
        if v["start"] in (0x23c6720, 0x3bdd5e0):
            a, j = v["start"], v["source_offset"]
            body = placed[j:j+319]
            assert frames[a] == a+319 and body == node[a+shift:a+shift+319]
            errors[a], = [f["destination_va"] for f in v["placed_relocations"]
                          if f["rule"] == "nv_serde_err"]
            print("verified visitor", hex(a), "error helper", hex(errors[a]))
    assert len(errors) == 2
    observed = probe()
    for a in STARTS:
        row, = [r for r in base["records"] if r["start"] == a]
        r = readers["records"][row["index"]]
        size, j = r["length"], r["offset"]
        assert frames[a] == row["end"] == a+size and row["id"] == r["id"]
        code = archive[j:j+size]
        assert digest(code) == r["partial_sha256"] == row["source_body_sha256"]
        fix, = [f["destination"] for f in r["fields"] if "fix_position" in f["name"]]
        dest, other = sorted(errors, key=lambda v: abs(errors[v]-fix))
        pos, = [k for k, reason in r["unresolved"] if reason == "rejected"]
        assert dict(offset=pos, kind=4, addend=-4, width=4) in row["relocations"]
        assert code[pos-1:pos+4] == b'\xe8' + bytes(4)
        assert decode(code, a)[pos-1].mnemonic == "call"

        def link(visitor):
            return code[:pos] + struct.pack("<i", visitor-4-a-pos) + code[pos+4:]

        candidate = link(dest)
        target = node[a+shift:a+shift+size]
        ins = decode(target, a)
        call = ins[pos-1]
        print(row["id"], "fix_position", hex(fix), "xref", hex(call.address),
              call.bytes.hex(), call.mnemonic, call.op_str)
        assert call.mnemonic == "call" and call.operands[0].imm == dest
        check_cfg(ins, size)
        assert digest(target) == r["target_body_sha256"]
        diffs = lambda blob: [i for i in range(size) if blob[i] != target[i]]
        assert diffs(code) == row["differences"]
        assert diffs(candidate) == ([] if size == 385 else list(range(238, 242)))
        assert link(other)[pos:pos+4] != target[pos:pos+4]
        bad, = [f for f in readers["rejected"] if f["id"] == r["id"] and f["offset"] == pos]
        assert link(bad["destination"])[pos:pos+4] != target[pos:pos+4]
        print("rejected prior", hex(bad["destination"]), "and swapped", hex(other))
        print("equal", size-len(diffs(code)), "->", size-len(diffs(candidate)), "/", size,
              "residual", diffs(candidate), "candidate", digest(candidate))
        if size == 385:
            delimiter(ins, observed)
        else:
            print("open", ins[235].mnemonic, ins[235].op_str, target[238:242].hex())


if __name__ == "__main__":
    main()
