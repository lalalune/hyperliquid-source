#!/usr/bin/env python3
"""Controls of RE-001-node115-p06-zip-inner. Usage: controls.py OUT [name ...], where OUT is a build.sh output
directory (its workspace OUT/b/ws is rebuilt in place, one variant after the other, and restored to the packet
form at the end). Each variant edits the zip_inner overlay text of fu_zip_inner.rs; each line prints the compiled
size of base::fu::zip_inner, its instruction count against #115 (0x1505f90, 1142 B, 238 instructions) and the
number of bytes that differ from #115 outside the relocation fields of the compiled object. Nothing in the
repository is modified. MIT."""
import os, sys, glob, shutil, subprocess
import capstone
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", "..", ".."))
NODE = os.path.join(ROOT, "artifacts/node/115/hl-node")
ADDR, SIZE = 0x1505F90, 1142
BASE = open(os.path.join(HERE, "fu_zip_inner.rs")).read()
BORROW = "    let r = n115_1535fd0(&shell);\n    drop(shell);\n    r?;\n"
V = dict()
V["base"] = []
V["borrow"] = [("    run_owned(shell)?;\n", BORROW)]
V["borrow-letcmd"] = [("    run_owned(shell)?;\n", BORROW),
                      ("    let mut shell = crate::shell::Shell {\n        cmd: format!(", "    let cmd = format!("),
                      ("        ),\n        output: crate::shell::Output::Capture,\n    };\n",
                       "        );\n    let mut shell = crate::shell::Shell { cmd, output: crate::shell::Output::Capture };\n")]
V["borrow-block"] = [("    let mut shell = crate::shell::Shell {", "    let r = {\n    let mut shell = crate::shell::Shell {"),
                     ("    run_owned(shell)?;\n", "    n115_1535fd0(&shell)\n    };\n    r?;\n")]
V["helper-no-inline-attr"] = [("#[inline]\npub fn run_owned", "pub fn run_owned")]
def node_bytes():
    f = open(NODE, "rb"); e = ELFFile(f); t = e.get_section_by_name(".text")
    f.seek(ADDR - t["sh_addr"] + t["sh_offset"]); return f.read(SIZE)
def compiled(objdir):
    for p in sorted(glob.glob(objdir + "/*.o")):
        e = ELFFile(open(p, "rb")); st = e.get_section_by_name(".symtab")
        if not st: continue
        for s in st.iter_symbols():
            if s["st_info"]["type"] == "STT_FUNC" and "9zip_inner17h" in s.name and s["st_shndx"] != "SHN_UNDEF":
                sec = e.get_section(s["st_shndx"]); lo = s["st_value"]; b = sec.data()[lo:lo + s["st_size"]]
                mask = set()
                for rs in e.iter_sections():
                    if isinstance(rs, RelocationSection) and rs["sh_info"] == s["st_shndx"]:
                        for r in rs.iter_relocations():
                            o = r["r_offset"] - lo
                            if 0 <= o < len(b): mask.update(range(o, o + 4))
                return b, mask
    return None, None
def run(out, name):
    ws = os.path.join(out, "b", "ws"); fu = os.path.join(ws, "base/src/fu.rs")
    txt = open(fu).read(); i = txt.index("// RE-001-node115-p06-zip-inner overlay")
    body = BASE
    for old, new in V[name]:
        assert body.count(old) == 1, (name, old); body = body.replace(old, new, 1)
    open(fu, "w").write(txt[:i] + body)
    for o in sorted(glob.glob(os.path.join(out, "b/release/deps/*.o"))): os.remove(o)
    env = dict(os.environ, RUSTFLAGS="-C save-temps", CARGO_TARGET_DIR=os.path.join(out, "b"))
    subprocess.run(["cargo", "+1.95.0", "build", "--offline", "--release", "-q", "--manifest-path",
                    os.path.join(ws, "Cargo.toml")], env=env, check=True, stderr=subprocess.DEVNULL)
    tmp = os.path.join(out, "ctl"); shutil.rmtree(tmp, ignore_errors=True); os.makedirs(tmp)
    for o in sorted(glob.glob(os.path.join(out, "b/release/deps/*.base-*.o"))): shutil.copy(o, tmp)
    b, mask = compiled(tmp); shutil.rmtree(tmp)
    n = node_bytes(); md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    ni = len(list(md.disasm(n, 0))); bi = len(list(md.disasm(b, 0)))
    diff = sum(1 for k in range(min(len(b), SIZE)) if k not in mask and b[k] != n[k]) + abs(len(b) - SIZE)
    print(name, "size", len(b), "instructions", bi, "vs", ni, "bytes differing outside relocations", diff, flush=True)
out = sys.argv[1]
names = sys.argv[2:] or list(V)
for name in names:
    run(out, name)
if names[-1] != "base":
    run(out, "base")
