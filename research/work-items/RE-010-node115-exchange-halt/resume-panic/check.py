"""Compare the missing-PDI panic and its two arguments without loading node code."""
import re
import subprocess
import sys
import struct
from pathlib import Path

here = Path(__file__).resolve().parent
sys.path.insert(0, str(here.parent/"resume-tracking"))
from replay import body, compare, data, elf, root, run, section, sha, src

assert root.name in ("resume-panic-A", "resume-panic-B")
deps = root/"target/release/deps"
deps.mkdir(parents=True, exist_ok=True)
obj = deps/"coll_lib-panic.o"
flags = "rustc +1.95.0 --edition=2021 -O -Crelocation-model=pie".split()
print(*flags)
for name in ["resume_panic.rs", "resume_debug.rs", "resume_error.rs", "resume.rs"]:
    print(name, sha((src/name).read_bytes()))
for mode in ("yes", "no"):
    run(*flags, "-Cforce-frame-pointers="+mode, "--crate-type=lib", "--emit=obj",
        src/"resume_panic.rs", "-o", obj)
    print("frame pointers", mode)
    print(run("objdump", "-dr", obj).replace(str(obj), obj.name))
    parent = section("4fail17h")
    prefix = section("Prefix")
    row, = [l.split() for l in run("objdump", "-h", obj).splitlines() if "fmt..Debug" in l]
    off, size = int(row[5], 16), int(row[2], 16)
    debug = row[1][6:], obj.read_bytes()[off:off+size], []
    assert f"RELOCATION RECORDS FOR [{row[1]}]" not in run("objdump", "-r", obj)
    assert parent[2][0][2] == ".text."+prefix[0] and parent[2][1][2] == ".text."+debug[0]
    assert parent[2][-1][2].endswith("panic_fmt") and prefix[2][0][2].endswith("3pad")
    print("extents", len(parent[1]), len(prefix[1]), size)
    if mode == "yes":
        compare(0x1680c30, parent, [0x1687590, 0x1687260, 0x4304a5, 0x64df6b8])
        names = parent[2][:2]
        run("objcopy", "-O", "binary", "-j", ".rodata.str1.1", obj, root/"template")
        template = (root/"template").read_bytes()
        assert template == data[0x4304a5:0x4304ab] == b"\xc0\x02: \xc0\x00"
        print("template", template.hex())
    else:
        assert [r[2] for r in names] == [r[2] for r in parent[2][:2]]
        compare(0x1687590, prefix, [0x64df720])
        compare(0x1687260, debug, [])
        assert debug[1][10] == 24
        bad = bytearray(debug[1])
        bad[10] = 16
        assert bad != body(0x1687260)[0]
        print("wrong vtable offset rejected")

rel = run("readelf", "-rW", elf)
for slot, dest in [(0x64df6a0, 0x1680c30), (0x64df720, 0x167fa70), (0x64df6b8, 0x1680e80),
                   (0x648c610, 0x46ef6d0), (0x648b9a8, 0x434c18)]:
    line, = re.findall(f"^{slot:016x} .*", rel, re.M)
    print(line)
    assert line.split()[2:] == ["R_X86_64_RELATIVE", f"{dest:x}"]
loc = 0x648b9a8-8192
n, line, col = struct.unpack_from("<QII", data, loc+8)
path = data[0x434c18:0x434c18+n]
print(data[loc:loc+24].hex(), path, line, col)
assert (path, line, col) == (b"l1/src/dex_registry/clearinghouses.rs", 17, 33)
for a in (0x2bee530, 0x54c9810, 0x54c9950):
    _, ins = body(a)
    args = [i for i in ins if 235 <= i.address-a <= 273]
    for i in args:
        print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str)
    assert args[0].op_str == "word ptr [rsp + 0x10], 0x156"
    assert args[4].op_str == "rdx, [rsp + 0x10]" and args[5].op_str == "esi, 0x2b"
    assert [i.address+i.size+i.disp for i in args if "rip" in i.op_str] == [
        0x7d3212, 0x648c5f8, 0x648b9a8, 0x64df6a0]

# Compare synthetic missing lookups to the separately built formatter.
base = Path("research/work-items/RE-001-i3920-hip3-check-and-subdeployers")
ext = (base/"ext.rs").read_text(encoding="utf-8").replace("[u64; 2]", "std::collections::BTreeSet<usize>").replace("0x4d8", "0x4e0")
(root/"ext.rs").write_text(ext, encoding="utf-8")
source = (base/"hip3_check.rs").read_text(encoding="utf-8").replace("#[derive(Debug)]", "")
start = source.index("#[inline(never)]\npub fn check_4c8")
end = source.index("#[repr(u16)]", start)
source = source[:start]+(src/"resume.rs").read_text(encoding="utf-8")+"\n"+source[end:]
(root/"lookup.rs").write_text(source+"\n"+(here/"lookup.rs").read_text(encoding="utf-8"), encoding="utf-8")
print("lookup", sha((root/"lookup.rs").read_bytes()))
prefix = data[0x7d3212:0x7d3212+43]
(root/"prefix").write_bytes(prefix)
args = flags+["-L", str(root)]
for name in ("ext", "resume_error", "resume_debug", "resume_panic"):
    lib = root/f"lib{name}.rlib"
    run(*args, "--crate-type=rlib", (root if name == "ext" else src)/(name+".rs"), "-o", lib)
    args += ["--extern", f"{name}={lib}"]
run(*args, "--test", root/"lookup.rs", "-o", root/"owned")
log = run(root/"owned", "--nocapture", "--test-threads=1")
print(log.split("finished in")[0].strip())
expected = prefix+b": "+data[0x4558a0:0x4558b0]
assert "panic="+expected.decode()+"\n" in log and "2 passed" in log
assert b"UnknownPdi" not in expected

# Replay the old derived Debug in the same lookup, preserving the failing output.
old = source.replace("#[repr(u16)]", "#[repr(u16)]\n#[derive(Debug)]", 1)
(root/"prior.rs").write_text(old, encoding="utf-8")
run(*args, "--test", root/"prior.rs", "-o", root/"prior")
prior = subprocess.run([root/"prior", "--test-threads=1", "--nocapture"],
                       check=True, capture_output=True, text=True)
line, = [s for s in prior.stderr.splitlines() if s.startswith(prefix.decode())]
print("prior", line)
assert line == prefix.decode()+": UnknownPdi" and line.encode() != expected

# Both tags take the same no-payload return in the real drop routine.
_, instructions = body(0x44e0810)
by_va = {i.address:i for i in instructions}
for tag, route in [
    (0x156, [0x44e0810, 0x44e0812, 0x44e0814, 0x44e0815, 0x44e0818, 0x44e081d,
             0x44e084b, 0x44e0850, 0x44e0852, 0x44e0857, 0x44e085a]),
    (0x178, [0x44e0810, 0x44e0812, 0x44e0814, 0x44e0815, 0x44e0818, 0x44e081d,
             0x44e084b, 0x44e0850, 0x44e08a5, 0x44e08aa, 0x44e08ac, 0x44e08b1,
             0x44e08b7, 0x44e08bc, 0x44e08be]),
]:
    pc = 0x44e0810
    for va in route+[0x44e09ca, 0x44e09cb, 0x44e09cd, 0x44e09cf]:
        assert va == pc
        i = by_va[pc]
        print(hex(tag), hex(pc), i.bytes.hex(), (i.mnemonic+" "+i.op_str).rstrip())
        pc += i.size
        if i.mnemonic == "movzx":
            assert i.op_str == "eax, word ptr [rdi]"
            eax = tag
        elif i.mnemonic == "add":
            assert i.op_str.startswith("eax, ")
            eax = (eax+i.operands[1].imm) & 0xffffffff
        elif i.mnemonic == "cmp":
            assert i.op_str.startswith("eax, ") and eax < 2**31
            diff = eax-i.operands[1].imm
        elif i.mnemonic.startswith("j"):
            if {"jg": diff > 0, "ja": diff > 0, "je": diff == 0, "jmp": True}[i.mnemonic]:
                pc = i.operands[0].imm
        else:
            assert i.mnemonic in ("push", "pop", "ret")
    assert i.mnemonic == "ret"
