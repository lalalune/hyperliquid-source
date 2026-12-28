# SPDX-License-Identifier: MIT
"""Offline map check. No node input or link step."""
from hashlib import sha256
from pathlib import Path
import re
import shutil
import subprocess

HERE = Path(__file__).resolve().parent
WAVE = HERE.parent / "RE-012-i3927-node-runtime-dec24-wave31/harness"
ENUM = WAVE / "base/src/lib.rs"
JEM = WAVE / "src/jem_shim.rs"
MAP = HERE.parents[2] / "src/node115-base/src/l1_map.rs"
MODEL = HERE / "model.rs"
RUST = ["rustc", "+1.95.0", "--edition=2024", "-Adead_code", "-Copt-level=3",
        "-Coverflow-checks=yes", "-Ccodegen-units=1", "--crate-type=lib",
        "--crate-name", "quorum", "--emit=llvm-ir", "-Cno-prepopulate-passes", "model.rs"]
OPT = ["opt", "-passes=default<O3>", "-rotation-max-header-size=0", "-S", "-o", "-"]
LLC = ["llc", "-trap-unreachable", "-no-trap-after-noreturn", "-O3", "-function-sections",
       "-data-sections", "-x86-relax-relocations=false", "-relocation-model=pic", "-filetype=obj", "-o", "-"]
DIGEST = "75fb4981dc9ee5a8f14cd323d0f8df7981310e07830fe936ad3d728bfb1153ab"


def optimized(folder):
    shutil.copyfile(JEM, folder / "jem_shim.rs")
    shutil.copyfile(MAP, folder / "l1_map.rs")
    text = ENUM.read_text()
    layout = text[text.index("#[rustfmt::skip]"):text.index("/// Opaque work")]
    (folder / "model.rs").write_text(layout + MODEL.read_text())
    subprocess.run(RUST, cwd=folder, check=True)
    ir = (folder / "quorum.ll").read_text()
    # Keep the three local calls direct and the chain-specific check external.
    for symbol in ("vote", "values", "matched"):
        ir = ir.replace("declare void @" + symbol, "declare hidden void @" + symbol)
    # Preserve the tree iterator helpers as calls inside the three drop loops.
    ir, count = re.subn(r"^define .*?dying_next.*? unnamed_addr ", lambda m: m[0]+"noinline ",
                        ir, flags=re.M)
    if count != 3:
        raise ValueError(f"observed {count} iterator definitions")
    return subprocess.check_output(OPT, input=ir, text=True)


def schedule(ir):
    match = re.search(r"^define void @check_maps\(.*?^}\n", ir, re.M | re.S)
    if not match or sha256(match[0].encode()).hexdigest() != DIGEST:
        raise ValueError("unexpected optimized map check")
    # Line references apply only to the checked 465-line function.
    lines = [""] + match[0].splitlines(True)
    # Store digest before height. Convert the matched count before local length.
    lines[28:31] = lines[29:31] + [lines[28]]
    lines[293:300] = lines[297:300] + lines[293:297]
    # Test the tree niche first, then handle the empty ring separately.
    lines[163:167] = ["""  %tree = icmp eq i64 %16, -9223372036854775808
  br i1 %tree, label %bb3.i, label %ring
ring:
  %empty = icmp eq i64 %16, 0
  br i1 %empty, label %bb15, label %bb2.i.i.i4.i.i
""", "", "", ""]
    # Construct both iterators at the join. On the ring arm the unused
    # tree tail is outside the active variant. Its length is unspecified.
    lines[72] = ""
    lines[79] = """  %which = phi i64 [ %., %bb25 ], [ 2, %bb26 ]
  %nitems = phi i64 [ %._12.sroa.7.0.copyload, %bb25 ], [ undef, %bb26 ]
  store i64 %which, ptr %it, align 8
""" + lines[79]
    tail = "".join(lines[61:69]).replace("%._12.sroa.6.0.copyload,", "%_12.sroa.6.0.copyload.sink,")
    lines[87] = tail.replace("%._12.sroa.7.0.copyload,", "%nitems,") + lines[87]
    lines[60:69] = [""]*9
    # The three iterator destruction paths are mutually exclusive. Share
    # their 24-byte next-result slot and preserve the lifetime markers.
    lines[3] = lines[5] = ""
    for i in range(20, len(lines)):
        lines[i] = re.sub(r"%_2\.i\.i\.i\.i\.i(62|83)\b", "%_2.i.i.i.i.i", lines[i])
    # The empty tied operand fixes the second tree flag's allocation.
    lines[230] = lines[230].replace("%.50 =", "%bit =") + '  %.50 = call i64 asm "", "={r8},0"(i64 %bit)\n'
    return ir[:match.start()] + "".join(lines) + ir[match.end():]


def build(folder):
    base = optimized(folder)
    return [subprocess.check_output(LLC, input=ir.encode()) for ir in (base, schedule(base))]
