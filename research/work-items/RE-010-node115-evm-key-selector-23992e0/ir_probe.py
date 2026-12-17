"""RE-010 (issue 3924): IR-level diagnostic for the EVM key selector rebuild. DIAGNOSTIC ONLY, no credit.

Builds the packet sources exactly like probe.py but with -Csave-temps, takes the post-thin-LTO IR of evm_keys,
and re-runs code generation with llc-22 (same LLVM 22 as rustc 1.95.0) on:
  base   - the unmodified IR (sanity: must give the same bytes rustc emitted),
  stores - the shared 0x107/0x108 error block with its four stores reordered to ptr@16, len@24, tag@0, cap@8,
  gep    - the BTreeSet from_iter out-pointer GEP (sret+8) moved to the start of its block,
  both   - both edits.
Each variant is compared with the node 115 copies using the masking of probe.py. The edits are hand-made IR
changes, so no result here is a byte-identity claim; they only localize which IR orderings the source still has
to produce. Needs llc-22 and llvm-dis-22 on PATH; prints SKIP otherwise.
"""
import difflib
import glob
import importlib.util
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("evm_probe", HERE / "probe.py")
probe = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(probe)
LLC = shutil.which("llc-22")
LLDIS = shutil.which("llvm-dis-22")

STORES = re.compile(
    r"  store i16 (%\d+), ptr %0, align 8\n"
    r"  (%\d+) = getelementptr inbounds nuw i8, ptr %0, i64 8\n"
    r"  store i64 (%\d+), ptr \2, align 8\n"
    r"  (%\d+) = getelementptr inbounds nuw i8, ptr %0, i64 16\n"
    r"  store ptr (%\d+), ptr \4, align 8\n"
    r"  (%\d+) = getelementptr inbounds nuw i8, ptr %0, i64 24\n"
    r"  store i64 (%\d+), ptr \6, align 8\n")
GEP = re.compile(r"  (%\d+) = getelementptr inbounds nuw i8, ptr %0, i64 8\n(  call void @\S*BTreeSet\S*from_iter[^\n]*\n)")


def symbol_body(obj):
    with open(obj, "rb") as h:
        e = ELFFile(h)
        for sym in e.get_section_by_name(".symtab").iter_symbols():
            if "8evm_keys" in sym.name and sym["st_info"]["type"] == "STT_FUNC" and sym["st_size"]:
                d = e.get_section(sym["st_shndx"]).data()
                return d[sym["st_value"]: sym["st_value"] + sym["st_size"]]
    return None


def build_ir(folder):
    for name in ("main.rs", "ext.rs"):
        (Path(folder) / name).write_bytes((HERE / name).read_bytes())
    subprocess.run(["rustc", *probe.FL, "--crate-name", "ext", "--crate-type", "rlib", "-Ccodegen-units=1",
                    "--emit=link=libext.rlib", "ext.rs"], cwd=folder, check=True)
    subprocess.run(["rustc", *probe.FL, "-Csave-temps", "--crate-name", "evm", "--crate-type", "bin", "--emit=obj",
                    "-Ccodegen-units=16", "-Clto=thin", "--extern", "ext=libext.rlib", "main.rs"], cwd=folder,
                   check=True)
    rustc_body = None
    for obj in sorted(glob.glob(str(Path(folder) / "evm.evm.*.o"))):
        rustc_body = rustc_body or symbol_body(obj)
    for bc in sorted(glob.glob(str(Path(folder) / "evm.evm.*.thin-lto-after-pm.bc"))):
        text = subprocess.run([LLDIS, bc, "-o", "-"], capture_output=True, text=True, check=True).stdout
        if re.search(r"^define .*8evm_keys", text, re.M):
            return text, rustc_body
    raise SystemExit("FAIL: evm_keys IR not found")


def fn_span(text):
    start = re.search(r"^define .*8evm_keys.*$", text, re.M).start()
    end = text.index("\n}\n", start) + 3
    return start, end


def edit_stores(text):
    s, e = fn_span(text)
    f, n = STORES.subn(lambda m: "  %s = getelementptr inbounds nuw i8, ptr %%0, i64 8\n"
                       "  %s = getelementptr inbounds nuw i8, ptr %%0, i64 16\n"
                       "  store ptr %s, ptr %s, align 8\n"
                       "  %s = getelementptr inbounds nuw i8, ptr %%0, i64 24\n"
                       "  store i64 %s, ptr %s, align 8\n"
                       "  store i16 %s, ptr %%0, align 8\n"
                       "  store i64 %s, ptr %s, align 8\n"
                       % (m.group(2), m.group(4), m.group(5), m.group(4), m.group(6), m.group(7), m.group(6),
                          m.group(1), m.group(3), m.group(2)), text[s:e])
    if n != 1:
        raise SystemExit("FAIL: shared error store block matched %d times" % n)
    return text[:s] + f + text[e:]


def edit_gep(text):
    s, e = fn_span(text)
    f = text[s:e]
    m = GEP.search(f)
    if not m:
        raise SystemExit("FAIL: from_iter out-pointer GEP not found")
    call = m.group(2).replace("dereferenceable(24) %s," % m.group(1), "dereferenceable(24) %gout,")
    f = f[:m.start()] + call + f[m.end():]
    label = list(re.finditer(r"^\d+:.*$", f[:m.start()], re.M))[-1]
    f = f[:label.end() + 1] + "  %gout = getelementptr inbounds nuw i8, ptr %0, i64 8\n" + f[label.end() + 1:]
    return text[:s] + f + text[e:]


def llc_body(text, folder, tag):
    ll = Path(folder) / ("v_%s.ll" % tag)
    obj = Path(folder) / ("v_%s.o" % tag)
    ll.write_text(text)
    subprocess.run([LLC, "-O3", "-relocation-model=pic", "-filetype=obj", str(ll), "-o", str(obj)], check=True)
    return symbol_body(obj)


def main():
    if not (LLC and LLDIS):
        print("SKIP: llc-22 / llvm-dis-22 not on PATH")
        return
    (probe.ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=probe.ROOT / "work") as folder:
        text, rustc_body = build_ir(folder)
        variants = [("base", text), ("stores", edit_stores(text)), ("gep", edit_gep(text)),
                    ("both", edit_gep(edit_stores(text)))]
        for tag, ir in variants:
            body = llc_body(ir, folder, tag)
            got = probe.dis(body, folder)
            line = "%-6s %d B, %d instructions" % (tag, len(body), len(got))
            if tag == "base":
                line += "; llc bytes == rustc bytes: %s" % (body == rustc_body)
            print(line)
            for va in probe.COPIES:
                tgt = probe.dis(probe.target(va), folder)
                sm = difflib.SequenceMatcher(None, tgt, got, autojunk=False)
                same = sum(b.size for b in sm.get_matching_blocks())
                diff = list(difflib.unified_diff(tgt, got, "target", "llc", n=0, lineterm=""))
                print("  %#x: %d/%d instructions equal (masked); %d diff hunks"
                      % (va, same, len(tgt), sum(1 for x in diff if x.startswith("@@"))))
                if "-v" in sys.argv and va == probe.COPIES[0]:
                    print("\n".join("    " + x for x in diff[2:]))


if __name__ == "__main__":
    main()
