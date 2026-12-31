"""Narrow the residue of the freeze check 0x2c202b0 against the freeze-switch candidate.

1. Rebuilds the freeze-switch root.rs against the live checks/freeze.rs and 20
   alternative loop bodies (variants.json), and diffs each check_frozen body with
   the target by instruction (RIP/branch/call immediates normalized).
2. IR probe: emits the base candidate as optimized LLVM IR, swaps the rustc
   emitted `trunc nuw i64 tag to i1` for the Spot test with `icmp eq i64 tag, 1`
   and lowers both with llc of the same LLVM major (LLVM_LLC, llc-MAJOR or
   /usr/lib/llvm-MAJOR/bin/llc).
3. MIR probe (diagnostic only, RUSTC_BOOTSTRAP): builds the `wild` variant with
   the UnreachableEnumBranching MIR pass disabled and records the inner Market
   switch before and after that pass.
Writes probe.json. Inference tool, not a source rebuild. Static only.
"""
import difflib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess as sp
import sys
import tempfile

Q = Path(__file__).resolve().parent
sys.path.insert(0, str(Q.parent))
import verify as v

VA = 0x2c202b0
SIZE = 1019
SW = Q.parent / "freeze-switch"
SRC = v.ROOT / "src/action-dispatch/src/checks/freeze.rs"
FLAGS = ["rustc", "+1.95.0", "--edition=2021", "-O", "-Coverflow-checks=yes"]
SPOT_TEST = re.compile(r"(%\S+) = trunc nuw i64 (%key\S*) to i1")


def prepare(d, helpers=""):
    native = (Q.parent / "native.rs").read_text()
    seg = native[native.index("#[derive"):native.index("#[repr(u16)]")]
    (d / "model.rs").write_text("use std::collections::BTreeSet;type User=[u8;20];\n" +
                                seg.replace("    fn frozen", "    #[inline(always)] pub fn frozen"))
    (d / "layout.rs").write_text((SW / "layout.rs").read_text() + helpers)
    sp.run(FLAGS + ["--crate-name", "types", "--crate-type=rlib", "layout.rs"], cwd=d, check=True)


def root_for(d, source_text):
    (d / "freeze.rs").write_text(source_text)
    root = (SW / "root.rs").read_text()
    old = "../../../../src/action-dispatch/src/checks/freeze.rs"
    assert root.count(old) == 1
    (d / "root.rs").write_text(root.replace(old, str(d / "freeze.rs")))
    return [str(d / "root.rs"), "--extern", "types=%s/libtypes.rlib" % d, "--crate-type=lib"]


def body_of(obj):
    found = [b for n, b, _ in v.object_functions(obj) if any("12check_frozen" in x for x in n)]
    assert len(found) == 1
    return found[0]


def norm(i):
    return i.mnemonic + " " + re.sub(r"0x[0-9a-f]+", "N", i.op_str)


def compare(target, body):
    cs = v.capstone.Cs(v.capstone.CS_ARCH_X86, v.capstone.CS_MODE_64)
    ti, si = list(cs.disasm(target, 0)), list(cs.disasm(body, 0))
    sm = difflib.SequenceMatcher(None, [norm(i) for i in ti], [norm(i) for i in si], autojunk=False)
    hunks = []
    for tag, i1, i2, j1, j2 in sm.get_opcodes():
        if tag == "equal":
            continue
        t = ["%x %s %s" % (i.address, i.mnemonic, i.op_str) for i in ti[i1:i2]]
        s = ["%x %s %s" % (i.address, i.mnemonic, i.op_str) for i in si[j1:j2]]
        hunks.append(dict(tag=tag, target=t, rust=s))
    spot = [i.op_str for i in si if (i.mnemonic == "cmp" and i.op_str in ("rax, 1", "rcx, 1"))
            or (i.mnemonic == "test" and i.op_str in ("al, 1", "dl, 1", "cl, 1"))]
    return dict(size=len(body), body_sha256=v.digest(body), hunks=len(hunks),
                tag_tests=spot, diff=hunks)


def find_llc(major):
    for cand in (os.environ.get("LLVM_LLC"), "llc-" + major, "/usr/lib/llvm-%s/bin/llc" % major, "llc"):
        if cand and shutil.which(cand):
            if re.search(r"LLVM version %s\." % major, sp.check_output([cand, "--version"], text=True)):
                return cand
    raise SystemExit("no llc for LLVM " + major)


def main():
    image = v.load_image()
    assert image.exact_fde(VA) == (VA, VA + SIZE)
    target = v.read(image, VA, SIZE)
    print("RE-010 #115", v.SHA256, sp.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
    print("target", hex(VA), SIZE, v.digest(target))
    spec = json.loads((Q / "variants.json").read_text())
    base_src = SRC.read_text()
    a, e = base_src.index("    for &key in keys"), base_src.rindex("\n}")
    result = dict(target=v.SHA256, va=VA, size=SIZE, target_body_sha256=v.digest(target),
                  source_path=str(SRC.relative_to(v.ROOT)), source_sha256=v.digest(SRC.read_bytes()),
                  variants=dict())
    with tempfile.TemporaryDirectory() as plain, tempfile.TemporaryDirectory() as helped:
        plain, helped = Path(plain), Path(helped)
        prepare(plain)
        prepare(helped, spec["layout_helpers"])
        runs = [("base", False, base_src)] + [
            (x["name"], x["layout_helpers"], base_src[:a] + x["body"] + base_src[e:] + x.get("append", ""))
            for x in spec["variants"]]
        for name, helpers, text in runs:
            d = helped if helpers else plain
            args = root_for(d, text)
            sp.run(FLAGS + args + ["--emit=obj", "-o", str(d / "o.o")], check=True)
            r = compare(target, body_of((d / "o.o").read_bytes()))
            result["variants"][name] = r
            print("variant %-9s size %4d hunks %2d tag-test %s sha %s" % (
                name, r["size"], r["hunks"], ",".join(r["tag_tests"]), r["body_sha256"][:16]))
        base = result["variants"]["base"]["body_sha256"]
        same = sorted(k for k, r in result["variants"].items() if r["body_sha256"] == base)
        print("identical to base:", len(same), "of", len(result["variants"]), " ".join(same))
        result["identical_to_base"] = same

        args = root_for(plain, base_src)
        sp.run(FLAGS + args + ["--emit=llvm-ir", "-o", str(plain / "base.ll")], check=True)
        ir = (plain / "base.ll").read_text()
        hits = SPOT_TEST.findall(ir)
        assert len(hits) == 1, hits
        patched = SPOT_TEST.sub(lambda m: "%s = icmp eq i64 %s, 1" % (m.group(1), m.group(2)), ir)
        (plain / "patched.ll").write_text(patched)
        major = re.search(r"LLVM version: (\d+)", sp.check_output(["rustc", "+1.95.0", "-vV"], text=True)).group(1)
        llc = find_llc(major)
        ir_probe = dict(llc_major=major, replaced=hits[0][0] + " = trunc nuw i64 " + hits[0][1] + " to i1")
        for name in ("base", "patched"):
            sp.run([llc, "-O3", "-relocation-model=pic", "-function-sections", "-trap-unreachable",
                    "-filetype=obj", str(plain / (name + ".ll")), "-o", str(plain / (name + ".o"))], check=True)
            r = compare(target, body_of((plain / (name + ".o")).read_bytes()))
            ir_probe[name] = r
            print("ir-probe %-7s size %4d hunks %2d tag-test %s" % (name, r["size"], r["hunks"], ",".join(r["tag_tests"])))
        result["ir_probe"] = ir_probe

        wild = [x for x in spec["variants"] if x["name"] == "wild"][0]
        args = root_for(plain, base_src[:a] + wild["body"] + base_src[e:])
        env = dict(os.environ, RUSTC_BOOTSTRAP="1")
        md = plain / "mir"
        sp.run(FLAGS + args + ["--emit=obj", "-o", str(plain / "ueb.o"),
                               "-Zmir-enable-passes=-UnreachableEnumBranching"], check=True, env=env)
        sp.run(FLAGS + args + ["--emit=obj", "-o", str(plain / "dump.o"), "-Zdump-mir=UnreachableEnumBranching",
                               "-Zdump-mir-dir=" + str(md)], check=True, env=env)
        mir = dict()
        for phase in ("before", "after"):
            [f] = [p for p in md.iterdir() if ".freeze-check." in p.name and p.name.endswith(phase + ".mir")]
            lines = f.read_text().splitlines()
            sw = [lines[i + 1].strip() for i, l in enumerate(lines)
                  if re.search(r"= discriminant\(_\d+\);", l) and "switchInt" in lines[i + 1]
                  and "[1: bb" in lines[i + 1]]
            mir[phase] = sw
            print("mir %-6s inner Market switch:" % phase, " | ".join(sw))
        r = compare(target, body_of((plain / "ueb.o").read_bytes()))
        mir["without_ueb"] = r
        print("mir-probe wild -UnreachableEnumBranching size %4d hunks %2d tag-test %s" % (
            r["size"], r["hunks"], ",".join(r["tag_tests"])))
        result["mir_probe"] = mir
    (Q / "probe.json").write_text(json.dumps(result, indent=1, sort_keys=True) + "\n")


if __name__ == "__main__":
    main()
