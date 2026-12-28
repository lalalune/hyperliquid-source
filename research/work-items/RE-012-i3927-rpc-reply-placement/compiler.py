# SPDX-License-Identifier: MIT
"""Compile the locked RPC model. No captured ELF input to any build stage."""
from hashlib import sha256
from pathlib import Path
import re
import runpy
import subprocess

HERE = Path(__file__).resolve().parent
PRIOR = HERE.parent / "RE-012-i3927-rpc-reply"
IR = "0b53e2d55f11491b0862edac45e5841a72182c8e20e5d27cbf332487571d7b80"
ASM = "c8d4a1331c01d9a1a1f8ae6b79cb4a1e00d10a2f825993b6e945f8b54b168eda"
LLC = ["llc", "-trap-unreachable", "-no-trap-after-noreturn", "-O3", "-function-sections",
       "-data-sections", "-x86-relax-relocations=false", "-relocation-model=pic", "-filetype=asm"]
MC = ["llvm-mc", "-triple=x86_64-unknown-linux-gnu", "-filetype=obj", "-x86-relax-relocations=false"]


def checked(text, pattern, digest):
    hits = re.findall(pattern, text, re.M | re.S)
    if len(hits) != 1 or sha256(hits[0].encode()).hexdigest() != digest:
        raise ValueError("unexpected compiler input " + digest)
    return hits[0]


def lower(module):
    body = checked(module, r"^define [^\n]*7Context5reply17.*?^}\n", IR)
    # One-based positions in the checked 578-line function.
    t = [""] + body.splitlines(True)

    def move_before(dest, *indices):
        group = "".join(t[i] for i in indices)
        for i in indices:
            t[i] = ""
        t[dest] = group + t[dest]

    # Reuse the range scratch space for the vector result. The input to
    # collect is a separate aligned copy of the seven initialized words.
    t[3] = t[3].replace("align 8", "align 16")
    t[3:7] = [t[i] for i in (6, 4, 3, 5)]
    move_before(484, 496, 481)
    copy = []
    for offset in (0, 16, 32, 48):
        ty = "i64" if offset == 48 else "<2 x i64>"
        copy.extend([
            f"  %from{offset} = getelementptr inbounds i8, ptr %values.i, i64 {offset}\n",
            f"  %to{offset} = getelementptr inbounds i8, ptr %_60.i, i64 {offset}\n",
            f"  %chunk{offset} = load {ty}, ptr %from{offset}, align 8\n",
        ])
        if offset == 32:
            copy.extend(f"  store <2 x i64> %chunk{k}, ptr %to{k}, align 16\n" for k in (0, 16, 32))
    t[483] = "".join(copy) + "  store i64 %chunk48, ptr %to48, align 16\n"

    # Extend the time temporary's lifetime, load seconds and nanoseconds
    # alongside the date, and form the counter pointer before the epoch test.
    move_before(26, 78)
    move_before(534, 137)
    move_before(96, 126, 127, 131, 132)
    move_before(135, 130)
    move_before(141, 156)

    # Retain the last-key read under the guard even on a low start.
    # Select the certificate pointer, then load its round on either arm.
    t[437] = t[437].replace("load i64", "load volatile i64")
    t[445] += '  %other = call ptr asm "", "={r8},0"(ptr %89)\n'
    t[448] = "  %91 = select i1 %.not19.i, ptr %87, ptr %other\n"
    t[449] = ""
    for at, name, ptr in ((450, "lo1", "%92"), (454, "lo2", "%93")):
        load = t[459].replace("%lower.sroa.0.0.i =", f"%{name} =")
        t[at] += load.replace("%lower.sroa.0.0.in.i", ptr)
    t[458] = "  %lower.sroa.0.0.i = phi i64 [ %lo1, %bb24.i ], [ %lo2, %bb25.i ]\n"
    t[459] = ""

    # Make both error edges explicit. Empty tied operands keep the existing
    # error discriminant local to each edge. No assembly instructions supplied.
    for label, at, source, tag in (("low", 461, "bb26.i", "errlo"), ("high", 465, "bb28.i", "errhi")):
        t[at] = t[at].replace("label %bb34.i", "label %" + label)
        for i in range(500, 504):
            t[i] = t[i].replace(f"%{source} ]", f"%{label} ]")
        t[466] += f'{label}:\n  %{tag} = call i64 asm sideeffect "", "=r,0"(i64 1)\n  br label %bb34.i\n'
        t[502] = t[502].replace(f"1, %{label}", f"%{tag}, %{label}")
    t[500], t[503] = t[503], t[500]
    # Placement preferences, not measured traffic.
    metadata = ""
    for line, first, second in ((58, 3, 4), (461, 6, 4), (465, 5, 5)):
        index = 9900 + line
        t[line] = t[line].rstrip("\n") + f", !prof !{index}\n"
        metadata += f'!{index} = !{{!"branch_weights", i32 {first}, i32 {second}}}\n'
    result = re.sub(r"%(\d+)\b", r"%v.\1", "".join(t))
    return module.replace(body, result) + metadata


def schedule(assembly):
    body = checked(assembly, r"^_ZN[^\n]*7Context5reply17[^\n]*:.*?^\.Lfunc_end\d+:\n", ASM)
    lines = [""] + body.splitlines(True)
    # Spill the end round before setting the error tag (R15 and R14).
    lines[55], lines[56] = lines[56], lines[55]
    # Prepare RDI and EDX before preserving RSI in R14 on the slow path.
    # The second line in the pair is an implicit-def comment.
    lines[512:516] = lines[514:516] + lines[512:514]
    return assembly.replace(body, "".join(lines))


def build(folder):
    c = runpy.run_path(str(PRIOR / "compiler.py"))
    c["CARGO"][-1] = "--emit=obj,llvm-ir"
    plain = c["build"](folder)
    ir, = (folder / "target/release/deps").glob("node-*.ll")
    asm = subprocess.check_output(LLC + ["-o", "-"], text=True, input=lower(ir.read_text()))
    return [plain] + [subprocess.check_output(MC + ["-o", "-"], input=s.encode())
                      for s in (asm, schedule(asm))]
