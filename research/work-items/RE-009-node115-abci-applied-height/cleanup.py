"""RE-009 #3923. Static split-landing comparison for the same worker. MIT."""
import argparse
import itertools
import json
import os
from pathlib import Path
import subprocess
import tempfile

import verify as v


def sites(body, rows, fields, target):
    """Include the register call and the frees outside the LSDA call-site ranges."""
    base = v.START if target else 0
    code = v.d.decode(body, base)
    names = {int(r[0 if target else 3], 16): v.EDGES[i][0] for i, r in enumerate(fields)}
    hits = []
    for pc, ins in code.items():
        if ins.mnemonic != "call":
            continue
        if pc not in names:
            assert pc == base+0x365 and ins.op_str == ("r12" if target else "rbp")
            names[pc] = "indirect lookup"
        groups = [i for i, (a, b, _, _) in enumerate(rows) if a <= pc < b]
        assert len(groups) <= 1
        hits.append([hex(pc), names[pc], groups[0] if groups else None])
    assert [r[2] for r in hits] == [0, 0, 1, 1, 1, 2, 3, None, None, 4, 5,
                                     6, 7, None, 8, 9, None, 10, 10, 10, 10, 10, 11, 11]
    return hits


def layout(body, target):
    # Coordinates relative to the start of each whole function. Match the
    # non-call operands literally. check_fields separately binds call operands.
    code = v.d.decode(body, 0)
    def block(pc, text):
        for line in text.splitlines():
            ins = code[pc]
            actual = "call" if ins.mnemonic == "call" else ins.mnemonic+" "+ins.op_str
            assert line == actual, (hex(pc), line, actual)
            pc += ins.size
        return pc

    # Both maps come from the staging return. Track the active first copy
    # separately from the original two descriptors, including the ring exit.
    assert block(0x14d if target else 0x151, """movups xmm0, xmmword ptr [rsp + 0xb0]
movups xmm1, xmmword ptr [rsp + 0xc0]
movups xmm2, xmmword ptr [rsp + 0xd0]
movups xmm3, xmmword ptr [rsp + 0xe0]
movaps xmmword ptr [rsp + 0x140], xmm1
movaps xmmword ptr [rsp + 0x130], xmm0
movaps xmmword ptr [rsp + 0x160], xmm3
movaps xmmword ptr [rsp + 0x150], xmm2""") == (0x18d if target else 0x191)
    slot = 0x10 if target else 0x20
    block(0x1b1 if target else 0x1aa, f"""movaps xmm0, xmmword ptr [rsp + 0x130]
movaps xmm1, xmmword ptr [rsp + 0x140]
movaps xmmword ptr [rsp + {slot:#x}], xmm0
movaps xmmword ptr [rsp + {slot+16:#x}], xmm1""")
    if target:
        block(0x413, "mov r13, qword ptr [rsp]\nje 0x431")
        block(0x18d, """mov r13, qword ptr [rsp + 0x130]
lea rax, [rbp + 1]
mov qword ptr [rsp + 0x128], rax
cmp r13, rax
sete al
mov dword ptr [rsp + 0xc], eax
je 0x431""")
        block(0x1db, "mov qword ptr [rsp], r13")
        block(0x431, """mov rsi, qword ptr [rsp + 0x150]
lea rax, [rbp + 1]
cmp rsi, rax
sete bpl
je 0x503""")
    else:
        block(0x415, "lea r13, [rbp + 1]\nje 0x433")
        block(0x191, """lea r13, [rbp + 1]
cmp qword ptr [rsp + 0x130], r13
sete al
mov dword ptr [rsp + 0xc], eax
je 0x433""")
        block(0x1d4, "mov qword ptr [rsp + 0x10], r13")
        block(0x433, """mov rsi, qword ptr [rsp + 0x150]
cmp rsi, r13
sete byte ptr [rsp + 0xb]
je 0x503""")
    block(0x18, "movabs rbp, 0x8000000000000000")
    start = 0x3b6 if target else 0x3b8
    block(start, """movaps xmm0, xmmword ptr [rsp + 0x130]
movaps xmm1, xmmword ptr [rsp + 0x140]
movaps xmmword ptr [rsp + 0xb0], xmm0
movaps xmmword ptr [rsp + 0xc0], xmm1
mov rax, qword ptr [rsp + 0xb0]
movabs rbp, 0x8000000000000000
cmp rax, rbp
jne """+("0x408" if target else "0x40a")+"""
lea rdi, [rsp + 0xb8]
"""+("mov r13, qword ptr [rsp]" if target else "lea r13, [rbp + 1]")+"\ncall")
    entry = 0x773 if target else 0x777
    saved = "[rsp]" if target else "[rsp + 0x10]"
    active = hex(slot)
    flags = ("mov bpl, 1", "test bpl, bpl") if target else (
        "mov byte ptr [rsp + 0xb], 1", "cmp byte ptr [rsp + 0xb], 0")
    clock, release, tree, producer, debit, dying, lookup, first, mark, second, last, resume = (
        (0x799, 0x7a0, 0x7ac, 0x7b1, 0x7ba, 0x7d8, 0x7e1, 0x7e4, 0x7ee, 0x7f9, 0x81d, 0x83f)
        if target else
        (0x79e, 0x7a6, 0x7b2, 0x7b7, 0x7c1, 0x7df, 0x7e9, 0x7ec, 0x7f6, 0x803, 0x826, 0x849))
    save = f"mov qword ptr {saved}, r13\nmov rbx, rax"
    assert block(entry, f"""{save}
mov rsi, qword ptr [rsp + 0xb0]
test rsi, rsi
jle {release:#x}
mov rdi, qword ptr [rsp + 0xb8]
xor edx, edx
call
jmp {release:#x}""") == clock
    assert block(clock, save) == release
    assert block(release, f"lea rdi, [rsp + 0x68]\ncall\njmp {second:#x}") == tree
    assert block(tree, f"mov rbx, rax\njmp {mark:#x}") == producer
    assert block(producer, f"{save}\njmp {second:#x}") == debit
    assert block(debit, f"""mov rbx, rax
cmp word ptr [rsp + 0xb0], 0x1a2
je {first:#x}
lea rdi, [rsp + 0xb0]
call
jmp {first:#x}""") == dying
    assert block(dying, f"{save}\njmp {last:#x}") == lookup
    assert block(lookup, "mov rbx, rax") == first
    assert block(first, f"lea rdi, [rsp + {active}]\ncall") == mark
    assert block(mark, flags[0]+"\nmov dword ptr [rsp + 0xc], 0") == second
    sentinel = "0x128" if target else "0x10"
    assert block(second, f"""{flags[1]}
je {last:#x}
mov rax, qword ptr [rsp + {sentinel}]
cmp qword ptr [rsp + 0x150], rax
je {last:#x}
lea rdi, [rsp + 0x150]
call""") == last
    test = ("""mov rax, qword ptr [rsp + 0x128]
cmp qword ptr [rsp], rax
setne al
test byte ptr [rsp + 0xc], al""" if target else """cmp byte ptr [rsp + 0xc], 0
je 0x849
mov rax, qword ptr [rsp + 0x10]
cmp qword ptr [rsp + 0x130], rax""")
    assert block(last, f"{test}\nje {resume:#x}\nlea rdi, [rsp + 0x130]\ncall") == resume
    assert block(resume, "mov rdi, rbx\ncall\ncall") == len(body)
    return [0, lookup, debit, tree, dying, producer, clock, entry, clock, entry, len(body)-6, 0]


def flags():
    """Algebra of the checked tests, assuming unchanged staged descriptors."""
    tree = 1 << 63
    absent = tree+1
    words = [absent, tree, 0, 1, 1024]
    cases = 0
    for row, a, b in itertools.product(range(1, 10), words, words):
        if (row <= 2 and a == absent) or (row == 3 and a != tree) or (row == 4 and b != tree):
            continue
        # Rows 1..3 set both flags on the exceptional path. Rows 5..9
        # inherit both SETEs. Row 4 skips the test for the second value.
        f = False if row <= 3 else (a == absent)
        s = True if row <= 3 else (b == absent)
        native_last = int(f) & int(a != absent)
        probe_last = f and a != absent
        assert native_last == probe_last == 0
        assert (row != 4 and s and b != absent) == (row <= 3 and b != absent)
        cases += 1
    return cases


def main(args, tmp):
    node = v.d.read_target(args.target.read_bytes())
    assert node.exact_fde(v.START) == (v.START, v.START+2125)
    p = node.offset(v.START)
    native = node.blob[p:p+2125]
    before = json.loads((v.HERE/"compiled.json").read_text())
    assert v.d.digest(native) == before["native_sha256"]
    assert before["unwind"]["object_rows"][3][2] == before["unwind"]["object_rows"][5][2]
    print("RE-009 #3923 node #115", v.d.SHA, "Capstone", v.capstone.__version__)
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
    print("CARGO_PROFILE_RELEASE_LTO=thin CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true",
          *v.CARGO, "--target-dir <temp>")
    subprocess.run([*v.CARGO, "--target-dir", str(tmp)], check=True,
                   env=dict(os.environ, CARGO_PROFILE_RELEASE_LTO="thin",
                            CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS="true"))
    deps = tmp/"release/deps"
    prefix = v.ITEMS/"RE-009-node115-abci-executed-rows/probe/types.rs"
    writer = v.BASE/"src/limited_display.rs"
    src = (prefix.read_text().split("pub type Slot")[0] + (v.HERE/"worker.rs").read_text() +
           "mod limited {\n"+writer.read_text()+"\n}")
    assert v.d.digest(src.encode()) == before["source_sha256"]
    site = "    }\n    if let Some(other) = second"
    assert src.count(site) == 1
    src = src.replace(site, "        drop(m);\n"+site)
    print(*v.FLAGS, "-Ldependency=<deps> --extern chrono=<rlib> probe.rs")
    obj, fields, data, lsda = v.build(src, deps)
    print("explicit drop(m)", len(obj), "vs", len(native), "fields", len(fields), flush=True)
    assert len(obj) == 2135 and len(fields) == 42
    assert (obj, fields, data, lsda) == v.build(src, deps)
    records = v.check_fields(native, obj, fields)
    pads = v.unwind(node, obj, lsda, records, split=True)
    left, right = pads["native"]["rows"], pads["object_rows"]
    hits = sites(native, left, records, True)
    other = sites(obj, right, records, False)
    assert [h[1:] for h in hits] == [h[1:] for h in other]
    for body, rows, target in [(native, left, True), (obj, right, False)]:
        base = v.START if target else 0
        assert [pad-base if pad else 0 for _, _, pad, _ in rows] == layout(body, target)
    print(len(hits), "calls including register lookup, 12 corresponding landing entries")
    print("first tree and producer pads", hex(left[3][2]), hex(left[5][2]),
          "object", hex(right[3][2]), hex(right[5][2]))
    print("legal flag combinations", flags())
    for off in (0x17f, 0x1c5, 0x415, 0x1a5, 0x441, 0x7af, 0x7b8, 0x7c5, 0x7df, 0x7ef, 0x80e, 0x82a, 0x830):
        bad = bytearray(native)
        bad[off] ^= 1
        try:
            layout(bad, True)
        except (AssertionError, KeyError, ValueError):
            continue
        raise ValueError(hex(off))
    print("thirteen copy, flag, landing, branch and tag mutations rejected")
    report = dict(target=v.d.SHA, va=hex(v.START), native_sha256=v.d.digest(native),
                  source_sha256=v.d.digest(src.encode()), native_tail=native[0x773:].hex(),
                  object_hex=obj.hex(), object_lsda=lsda.hex(), fields=records, unwind=pads,
                  calls=hits, object_calls=other)
    path = v.HERE/"cleanup.json"
    raw = json.dumps(report, indent=2)+"\n"
    if args.write:
        path.write_text(raw)
    assert v.stable_names(path.read_text()) == v.stable_names(raw)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--target", type=Path, required=True)
    parser.add_argument("--write", action="store_true")
    with tempfile.TemporaryDirectory(dir="work") as folder:
        main(parser.parse_args(), Path(folder).resolve())
