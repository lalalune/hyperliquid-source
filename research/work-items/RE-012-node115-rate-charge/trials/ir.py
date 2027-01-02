"""Lower the probe charge IR with the toolchain llc, once as rustc emits it and once with
each hand-written replacement of the amount update. Compiles only; nothing is executed.
Usage, from the repository root: python3 ir.py OUTPUT_DIRECTORY"""
import glob, os, re, shutil, subprocess, sys

PACKET = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
REPO = os.path.dirname(os.path.dirname(os.path.dirname(PACKET)))
SAT = "  %31 = call i64 @llvm.uadd.sat.i64(i64 %_10, i64 %amount)\n"
OVF = ("  %w = call { i64, i1 } @llvm.uadd.with.overflow.i64(i64 %_10, i64 %amount)\n"
       "  %s1 = extractvalue { i64, i1 } %w, 0\n  %o1 = extractvalue { i64, i1 } %w, 1\n")
CMP = "  %s1 = add i64 %_10, %amount\n  %o1 = icmp ult i64 %s1, %_10\n"
FORMS = [
    ("as emitted: uadd.sat", SAT),
    ("add, icmp ult, select(o, -1, s)", CMP + "  %31 = select i1 %o1, i64 -1, i64 %s1\n"),
    ("uadd.with.overflow, select(o, -1, s)", OVF + "  %31 = select i1 %o1, i64 -1, i64 %s1\n"),
    ("uadd.with.overflow, t = select(o, -1, s), select(!o, s, t)",
     OVF + "  %n = xor i1 %o1, true\n  %t = select i1 %o1, i64 -1, i64 %s1\n  %31 = select i1 %n, i64 %s1, i64 %t\n"),
    ("uadd.with.overflow, select(o, uadd.sat, s)",
     OVF + "  %t = call i64 @llvm.uadd.sat.i64(i64 %_10, i64 %amount)\n  %31 = select i1 %o1, i64 %t, i64 %s1\n"),
    ("add, icmp ult, select(o, uadd.sat, s)",
     CMP + "  %t = call i64 @llvm.uadd.sat.i64(i64 %_10, i64 %amount)\n  %31 = select i1 %o1, i64 %t, i64 %s1\n"),
]
DECL = "declare { i64, i1 } @llvm.uadd.with.overflow.i64(i64, i64)\n"

NODE_FORM = '        // The node keeps both the plain sum and the saturated value and selects on the\n        // overflow flag (cmovb then cmovae at 0x59db4d1). A bare saturating_add folds to\n        // one cmovb. `if sum < row.amount` in place of the flag gives the same instructions.\n        let (sum, overflow) = row.amount.overflowing_add(amount);\n        let saturated = row.amount.saturating_add(amount);\n        row.amount = if overflow { saturated } else { sum };\n'
PLAIN = "        row.amount = row.amount.saturating_add(amount);\n"


def plain(text):
    """The probe with the earlier one-line saturating_add, as these trials used."""
    assert text.count(NODE_FORM) == 1
    return text.replace(NODE_FORM, PLAIN)


def main():
    out = os.path.realpath(sys.argv[1])
    work = os.path.join(out, "x", "y", "rc")
    shutil.rmtree(work, ignore_errors=True)
    shutil.copytree(PACKET, work, ignore=shutil.ignore_patterns("trials"))
    if not os.path.lexists(os.path.join(out, "src")):
        os.symlink(os.path.join(REPO, "src"), os.path.join(out, "src"))
    main_rs = os.path.join(work, "src", "main.rs")
    text = plain(open(main_rs).read())
    open(main_rs, "w").write(text)
    target = os.path.join(out, "target")
    env = dict(os.environ, CARGO_INCREMENTAL="0", CARGO_TARGET_DIR=target)
    subprocess.run(["cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked", "-q", "--bin", "rate-charge",
                    "--", "--emit=llvm-ir,link"], cwd=work, env=env, check=True, stderr=subprocess.DEVNULL)
    sysroot = subprocess.run(["rustc", "+1.95.0", "--print", "sysroot"], capture_output=True, text=True,
                             check=True).stdout.strip()
    llc = os.path.join(sysroot, "lib", "rustlib", "x86_64-unknown-linux-gnu", "bin", "llc")
    print(subprocess.run([llc, "--version"], capture_output=True, text=True).stdout.splitlines()[1].strip())
    module = [f for f in sorted(glob.glob(os.path.join(target, "release", "deps", "rate_charge-*.rate_charge.*.ll")))
              if re.search(r"define[^\n]*RateBuckets6charge17h", open(f).read())]
    assert len(module) == 1, module
    ir = open(module[0]).read()
    assert ir.count(SAT) == 1
    for name, form in FORMS:
        text = ir.replace(SAT, form)
        if "uadd.with.overflow" in form and "@llvm.uadd.with.overflow.i64(i64, i64)" not in text:
            text += DECL
        ll, asm = os.path.join(out, "form.ll"), os.path.join(out, "form.s")
        open(ll, "w").write(text)
        subprocess.run([llc, "-O3", "--x86-asm-syntax=intel", ll, "-o", asm], check=True)
        body = re.search(r"\n_ZN[^\n]*RateBuckets6charge17h[^\n]*\n(.*?)\.Lfunc_end", open(asm).read(), re.S)
        lines = [l.strip() for l in body.group(1).splitlines()]
        at = [i for i, l in enumerate(lines) if "r13 - 16]" in l][0]
        print("== " + name)
        print("\n".join(re.sub(r"\s+", " ", l) for l in lines[at:at + 6]))
    print("target 0x59db4c3: add r12,[r13-0x10]; mov rbp,-1; mov rax,r12; cmovb rax,rbp; cmovae rax,r12; mov [r13-0x10],rax")

main()
