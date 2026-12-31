"""RE-009 #3923. Static comparison of the inline tree lookup only. MIT."""
import argparse
import bisect
import json
from pathlib import Path
import re
import runpy
import struct
import subprocess
import tempfile

import capstone

if not __debug__:
    raise SystemExit("assertions required")
HERE = Path(__file__).resolve().parent
d = runpy.run_path(str(Path("research/work-items/RE-009-node115-abci-round-return/verify.py")))["d"]
START = 0x22ed900
CMD = ["rustc", "+1.95.0", "--edition=2024", "--crate-type=lib", "-O",
       "-Coverflow-checks=yes", "--emit=obj", "-Ccodegen-units=1", "-Awarnings", "tree.rs"]


def build(source):
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        root = Path(tmp)
        (root / "tree.rs").write_text(source)
        print(*CMD)
        subprocess.run(CMD, cwd=root, check=True)
        obj = d.Object((root / "tree.o").read_bytes())
        (_, idx, offset, length), = [r for r in obj.functions if r[0] == "step"]
        section = obj.sections[idx]["name"]
        code = obj.data[section]
        assert offset == 0 and length == len(code)
        return code, list(obj.relocations(section))


def tree(code, start, end, hit, miss, native):
    # The only register substitution is in the loop's three scratch registers.
    decoded = d.decode(code, start)
    rows = [i for pc, i in decoded.items() if pc < end]
    assert rows[-1].address + rows[-1].size == end
    labels = {ins.address: str(i) for i, ins in enumerate(rows)}
    labels.update({hit: "hit", miss: "miss"})
    result = []
    for ins in rows:
        op = ins.op_str
        if ins.mnemonic.startswith("j"):
            op = labels[int(op, 16)]
        elif not native:
            op = re.sub(r"\br(8|9|10)([bd]?)\b",
                        lambda m: "r" + str(1+int(m[1])) + m[2], op)
        result.append((ins.mnemonic, op))
    return result


def signature(ins):
    return (ins.mnemonic + " " + ins.op_str).strip()


def trace(node, native, obj):
    n = d.decode(native, START)
    o = d.decode(obj, 0)
    # Entry, null root, query and height. NEG sets OF only at the signed minimum.
    target = {
        0x22ed918: "movabs rbp, 0x8000000000000000",
        0x22ed922: "mov r14, qword ptr [rsi]",
        0x22ed92d: "cmp dword ptr [r14 + 0x80], 1",
        0x22ed935: "jne 0x22ed9d6",
        0x22ed93b: "mov rcx, qword ptr [r14 + 0x88]",
        0x22ed94a: "mov r15, qword ptr [r14 + 0x590]",
        0x22ed951: "cmp r15, rbp",
        0x22ed954: "jne 0x22ed9db",
        0x22ed95a: "mov rax, qword ptr [r14 + 0x598]",
        0x22ed961: "test rax, rax",
        0x22ed964: "je 0x22ed9d6",
        0x22ed966: "mov rdx, qword ptr [r14 + 0x5a0]",
        0x22ed96d: "xor r8d, r8d",
        0x22ed9d6: "xor r8d, r8d",
        0x22ed9d9: "jmp 0x22eda32",
        0x22edfe8: "jmp 0x22eda32",
        0x22eda26: "sub rax, rdi",
        0x22eda29: "mov r9, qword ptr [rax]",
        0x22eda2c: "mov r8d, 1",
        0x22eda47: "call qword ptr [rip + 0x41f74f3]",
    }
    source = {0x11:target[0x22ed922], 0x1c:target[0x22ed92d], 0x24:"jne 0x108",
              0x2a:target[0x22ed93b], 0x36:"mov r12, qword ptr [r14 + 0x590]",
              0x3d:"mov rax, r12", 0x40:"neg rax", 0x43:"jno 0xc2",
              0x49:target[0x22ed95a], 0x50:"test rax, rax", 0x53:"je 0x108",
              0x59:target[0x22ed966], 0x108:"xor r8d, r8d", 0x10b:"jmp 0x119",
              0x10d:target[0x22eda26], 0x110:target[0x22eda29], 0x113:target[0x22eda2c],
              0x12f:"call qword ptr [rip]"}
    for rows, insns in [(target, n), (source, o)]:
        for pc, want in rows.items():
            assert signature(insns[pc]) == want, hex(pc)
    assert 0x22eda4d + struct.unpack("<i", n[0x22eda47].bytes[-4:])[0] == 0x64e4f40
    assert node.relative()[0x64e4f40] == 0x3c3f780
    for asm, begin, end in [(n, 0x22eda32, 0x22eda47), (o, 0x119, 0x12f)]:
        assert all(not re.search(r"\br[89]", ins.op_str) for pc, ins in asm.items() if begin <= pc < end)
    return target, source


def boundary_cases():
    # Algebra of the checked loop for a legal node. No captured code is run.
    mask = (1 << 64) - 1
    count = 0
    for size in range(12):
        keys = sorted({1, 4, 6, 8, 10, 12, 14, 16, 1 << 63, mask-3, mask-1})[:size]
        for query in sorted({0, mask, *[x+j for x in keys for j in (-1, 0, 1)]}):
            expected = bisect.bisect_left(keys, query)
            for height in (0, 1, 9):
                disp, idx, hit = -88, -1, None
                while size*8 + disp != -88:
                    key_byte = idx*8 + 16
                    assert 8 <= key_byte < 96
                    key = keys[(key_byte-8)//8]
                    order = (int(query > key) - int(query < key)) & 255
                    disp -= 8
                    idx += 1
                    if order == 0:
                        hit = -disp
                        break
                    if order != 1:
                        break
                else:
                    idx = size
                if hit is not None:
                    result = ("value", hit)
                elif height:
                    result = ("edge", 192 + 8*idx)
                else:
                    result = ("none", None)
                if expected < size and keys[expected] == query:
                    assert result == ("value", 96+8*expected)
                else:
                    assert idx == expected
                    assert result == (("edge", 192+8*expected) if height else ("none", None))
                count += 1
    return count


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--target", required=True, type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    node = d.read_target(args.target.read_bytes())
    print("RE-009 #3923 Linux x86-64 node #115", d.SHA, "Capstone", capstone.__version__)
    print(subprocess.check_output(["rustc", "+1.95.0", "-Vv"], text=True).strip())
    assert node.exact_fde(START) == (START, START+2125)
    at = node.offset(START)
    native = node.blob[at:at+2125]
    src = (HERE / "tree.rs").read_text()
    obj, fields = build(src)
    assert (obj, fields) == build(src)
    assert len(obj) == 344 and (0x131, 9, "stage", -4) in fields
    anchors = trace(node, native, obj)

    def check_target(body):
        return tree(body, 0x22ed970, 0x22ed9d6, 0x22eda26, 0x22edfe8, True)

    loop = native[0x70:0xd6]
    result = check_target(loop)
    assert result == tree(obj[0x60:0xc2], 0x60, 0xc2, 0x10d, 0x108, False)
    assert all(not (0x60 <= p < 0xc2) for p, *_ in fields)
    survivors = []
    for i in range(len(loop)):
        bad = bytearray(loop)
        bad[i] ^= 1
        try:
            got = check_target(bad)
        except (KeyError, ValueError, AssertionError):
            continue
        if got == result:
            survivors.append(i)
    assert survivors == [30] and loop[29:32] == bytes.fromhex("0f1f00")
    print("Capstone renders both 0f1f00 and 0f1e00 as nop dword ptr [rax] at +29")
    signed = src.replace("BTreeMap<u64, u64>", "BTreeMap<i64, u64>").replace("tree.get(&key)", "tree.get(&(key as i64))")
    control, _ = build(signed)
    assert len(control) == 347
    signed_ins = d.decode(control, 0)
    assert [ins.mnemonic for ins in signed_ins.values() if ins.mnemonic == "setg"] == ["setg"]
    assert result[10][0] == "seta"
    n = boundary_cases()
    print("unmatched extents", len(obj), len(native), "tree instructions", len(result),
          "loop lengths", 98, len(loop), "mutations rejected", len(loop)-len(survivors))
    print("signed control", len(control), "setg instead of seta, algebra cases", n)
    data = dict(target_sha256=d.SHA, target_start=hex(START), target_body_sha256=d.digest(native),
                source_sha256=d.digest(src.encode()), object_hex=obj.hex(), fields=fields,
                target_loop=loop.hex(), anchors=anchors, instructions=result,
                signed_control=control.hex(), cases=n, surviving_changes=survivors)
    f = HERE / "compiled.json"
    text = json.dumps(data, indent=2, sort_keys=True)+"\n"
    if args.write:
        f.write_text(text)
    assert f.read_text() == text


if __name__ == "__main__":
    main()
