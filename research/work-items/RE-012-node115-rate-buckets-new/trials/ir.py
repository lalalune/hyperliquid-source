"""Lower the probe IR of RateBuckets::ip with the toolchain llc, as rustc emits it and with the last
std KEYS increment (add and store) moved after the window division, and compare each object with
bytecmp.py. Compiles only; nothing is executed. Usage, from the repository root: python3 ir.py OUT"""
import glob, os, re, shutil, subprocess, sys

PACKET = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
REPO = os.path.dirname(os.path.dirname(os.path.dirname(PACKET)))


def main():
    out = os.path.realpath(sys.argv[1])
    work = os.path.join(out, "x", "y", "rbn")
    shutil.rmtree(work, ignore_errors=True)
    shutil.copytree(PACKET, work, ignore=shutil.ignore_patterns("trials"))
    if not os.path.lexists(os.path.join(out, "src")):
        os.symlink(os.path.join(REPO, "src"), os.path.join(out, "src"))
    target = os.path.join(out, "target")
    env = dict(os.environ, CARGO_INCREMENTAL="0", CARGO_TARGET_DIR=target)
    subprocess.run(["cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked", "-q", "--bin",
                    "rate-buckets-new", "--", "--emit=llvm-ir,link"], cwd=work, env=env, check=True,
                   stderr=subprocess.DEVNULL)
    sysroot = subprocess.run(["rustc", "+1.95.0", "--print", "sysroot"], capture_output=True, text=True,
                             check=True).stdout.strip()
    llc = os.path.join(sysroot, "lib", "rustlib", "x86_64-unknown-linux-gnu", "bin", "llc")
    print(subprocess.run([llc, "--version"], capture_output=True, text=True).stdout.splitlines()[1].strip())
    module = [f for f in sorted(glob.glob(os.path.join(target, "release", "deps", "rate_buckets_new-*.rate_buckets_new.*.ll")))
              if re.search(r"define[^\n]*RateBuckets2ip17h", open(f).read())]
    assert len(module) == 1, module
    ir = open(module[0]).read()
    body = re.search(r"\ndefine[^\n]*RateBuckets2ip17h.*?\n}\n", ir, re.S).group(0)
    div = re.search(r"\n  %\d+ = udiv i64 31536000000, %\d+\n", body).group(0)
    window = body.index(div)
    adds = [m for m in re.finditer(r"\n  (%_4\.i\.i\.i\d+) = add i64 %_9\.i\.i\.i\d+, 1\n  store i64 \1, ptr %_3\.i\.i, align 8, !noalias !\d+\n",
                                   body) if m.start() < window]
    last = adds[-1].group(0)
    moved = body.replace(last, "\n", 1).replace(div, div + last[1:], 1)
    for name, text in [("as emitted", ir), ("last KEYS add and store after the window division", ir.replace(body, moved))]:
        ll, obj = os.path.join(out, "form.ll"), os.path.join(out, "form.o")
        open(ll, "w").write(text)
        subprocess.run([llc, "-O3", "--relocation-model=pic", "-filetype=obj", ll, "-o", obj], check=True)
        res = subprocess.run(["python3", "-B", os.path.join(PACKET, "bytecmp.py"), obj], cwd=REPO,
                             capture_output=True, text=True).stdout.splitlines()
        print("== " + name)
        print("\n".join(res[:4]))
    print("+0x0c0 in an object is the unrelocated TLS slot load; the linked probe has the thread-pointer offset there")


main()
