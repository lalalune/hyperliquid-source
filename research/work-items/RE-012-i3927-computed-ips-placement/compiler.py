# SPDX-License-Identifier: MIT
"""Compile the computed IP model without reading any target bytes."""
from hashlib import sha256
from pathlib import Path
import re
import subprocess

HERE = Path(__file__).resolve().parent
IR = "86e433f8fac04072e1b89d820a8127498a676e157a51e476450274ed27f523ed"
LLC = ["llc", "-trap-unreachable", "-no-trap-after-noreturn", "-O3", "-function-sections",
       "-data-sections", "-x86-relax-relocations=false", "-relocation-model=pic", "-filetype=obj"]


def lower(module):
    bodies = re.findall(r"^define [^\n]*@view\(.*?^}\n", module, re.S | re.M)
    if len(bodies) != 1 or sha256(bodies[0].encode()).hexdigest() != IR:
        raise ValueError("unexpected view IR")
    # Positions are one-based in the pinned 619-line Rust output.
    t = [""] + bodies[0].splitlines(True)

    def before(dest, *indices):
        group = "".join(t[i] for i in indices)
        for i in indices:
            t[i] = ""
        t[dest] = group + t[dest]

    # Both projection arms carry four words. Join the stores instead of
    # copying the deque separately. Words beyond its 32 bytes are inactive.
    before(29, 33, 34, 38, 39, 36, 37)
    t[40] = ""
    t[42] = "  %zero = ptrtoint ptr %4 to i64\n" + t[42].replace("i64 0", "i64 %zero")
    t[44] = t[44].replace("ptr null", "i64 %cap")
    for i in (48, 56):
        t[i] = t[i].replace("%_40.sroa.0.sroa.7.sroa.6.0", "%7", 1)
    t[50] = t[50].replace("%_40.sroa.0.sroa.0.0,", "%len,")
    t[58] = t[58].replace("%_40.sroa.5.0,", "%tail,")
    t[62] = t[63] = ""
    t[67] += ("  %cap = phi i64 [ 0, %bb22 ], [ %1, %bb23 ]\n"
              "  %len = phi i64 [ %_40.sroa.0.sroa.0.0, %bb22 ], [ %_51, %bb23 ]\n"
              "  %tail = phi i64 [ %_40.sroa.5.0, %bb22 ], [ undef, %bb23 ]\n")
    before(69, *range(43, 59))

    # Keep the borrowed history length in RDI through an empty tied operand.
    # Schedule iterator tag extensions relative to their independent lengths.
    before(148, 171, 172)
    t[88] += '  %history_len = call i64 asm "", "={rdi},0"(i64 %_6.sroa.5.0.i)\n'
    t[140] = t[140].replace("%_6.sroa.5.0.i", "%history_len")
    before(89, 86)
    before(308, 305)
    before(408, 411)

    # Split the shared drop flag into two edges. Failure in excluded()
    # still owns main, whereas finish() has already consumed it.
    t[443] = t[437] + t[438].replace("%bb19", "%bb18")
    t[347] = t[348] = t[434] = t[435] = ""
    t[438] = t[438].replace("%bb19", "%bb16")
    t[129] = t[129].replace("[ %.pn.pn, %bb19 ]", "[ %.pn, %bb15 ]")
    t[612] = t[612].replace("[ %.pn.pn, %bb19 ]", "[ %61, %cleanup3 ]")
    t[174] = t[174].replace("%cleanup", "%failfold")
    t[138] = "failfold:\n  %exfold = landingpad { ptr, i32 } cleanup\n  br label %bb16\n"
    t[129] = t[129].rstrip() + ", [ %exfold, %failfold ]\n"
    # Enter dying_next at the existing loop head, without a peeled call.
    t[583:592] = ["  br label %bb4.i.i.i.i.i\n", t[589]] + [""]*7

    # Copy the cloned set length first, followed by root and height.
    t[535] = ""
    for i in (16, 0, 8):
        t[535] += (f"  %src{i} = getelementptr i8, ptr %_93, i64 {i}\n"
                   f"  %dst{i} = getelementptr i8, ptr %73, i64 {i}\n"
                   f"  %word{i} = load i64, ptr %src{i}, align 8\n"
                   f"  store i64 %word{i}, ptr %dst{i}, align 8\n")

    # Reuse non-overlapping temporary storage. The selected, main, excluded
    # and by_signer containers all retain independent addresses.
    before(396, 289)
    slots = {"_9": ("_23", "_5", "_66", "_29", "_31", "_16", "_93", "_x.i.i.i"),
             "_6": ("_14", "_22", "main1", "_2.i.i.i.i.i")}
    for slot, items in slots.items():
        uses = re.compile(r"%(" + "|".join(map(re.escape, items)) + r")(?![\w.])")
        for i, line in enumerate(t):
            if any(f"  %{name} = alloca" in line for name in items):
                t[i] = ""
            else:
                t[i] = uses.sub("%" + slot, line)
            if "%_9 = alloca" in t[i]:
                t[i] = t[i].replace("align 8", "align 16")
    return module.replace(bodies[0], re.sub(r"%(\d+)\b", r"%v.\1", "".join(t)))


def build(folder):
    (folder / "model.rs").write_bytes((HERE / "model.rs").read_bytes())
    subprocess.run(["rustc", "+1.95.0", "--edition=2024", "--crate-type=lib", "-Copt-level=3",
                    "-Ccodegen-units=1", "-Coverflow-checks=yes", "--emit=llvm-ir", "model.rs"],
                   cwd=folder, check=True)
    module = (folder / "model.ll").read_text()
    # Internal calls bind locally. The projector and main keys remain indirect.
    module, count = re.subn(r"^declare (.*?@(select|fold|signers|pairs|ordered|excluded|finish)\()",
                            r"declare hidden \1", module, flags=re.M)
    if count != 7:
        raise ValueError("unexpected helper declarations")
    return [subprocess.check_output(LLC + ["-o", "-"], input=ir.encode(), cwd=folder)
            for ir in (module, lower(module))]
