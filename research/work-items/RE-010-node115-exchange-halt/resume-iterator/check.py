"""Offline ThinLTO comparison of the argument cache forced on HIP-3 resume."""
from pathlib import Path
import re
import shutil
import subprocess
import sys

here = Path(__file__).resolve().parent
sys.path.insert(0, str(here.parent/"resume-tracking"))
from replay import base, body, compare, elf, root, run, section, sha, data

root.mkdir(exist_ok=True)
assert all(p.name == "target" for p in root.iterdir())
for name in ("Cargo.lock", "Cargo.toml", "lib_coll/Cargo.toml", "bin_coll/Cargo.toml"):
    (root/name).parent.mkdir(exist_ok=True)
    shutil.copy(base/name, root/name)
with (root/"Cargo.toml").open("a") as f:
    f.write("\n[profile.release.package.hl_w12_coll_lib]\ncodegen-units = 16\n")
for part in ("lib_coll", "bin_coll"):
    (root/part/"src").mkdir()
shutil.copy("src/node115-base/src/build_mode.rs", root/"lib_coll/src/lib.rs")
(root/"bin_coll/src/main.rs").write_text("""#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    std::hint::black_box(hl_w12_coll_lib::cached_arguments());
}
""", encoding="utf-8")
for f in sorted([*root.glob("Cargo.*"), *root.glob("*/Cargo.toml"), *root.glob("*/src/*.rs")]):
    if f.is_file():
        print(f.relative_to(root), sha(f.read_bytes()))
cmd = "cargo +1.95.0 rustc --offline --locked --release -p hl_w12_coll_bin -- -C save-temps"
print(cmd)
subprocess.run(cmd.split(), check=True, cwd=root)
# The needle suffix has addend -3. Keep each complete relocation
# expression before grouping the symbolic references.
entries = []
for obj in (root/"target/release/deps").glob("*coll_lib-*.o"):
    for line in run("objdump", "-h", obj).splitlines():
        if ".text." in line and "6FnOnce9call_once17h" in line:
            row = line.split()
            entries.append((obj, row[1], int(row[5], 16), int(row[2], 16)))
(obj, name, start, size), = entries
raw = obj.read_bytes()[start:start+size]
block = run("objdump", "-r", obj).split(f"RELOCATION RECORDS FOR [{name}]:")[1].split("\n\n")[0]
print(block.rstrip())
rel = []
for line in block.splitlines()[2:]:
    off, kind, ref = line.split()
    sym, addend = ref.split("-0x")
    assert int(addend, 16) in (3, 4)
    rel.append((int(off, 16), kind, sym))
target, code = body(0x1568de0)
print(name, len(raw), sha(raw), raw.hex())
print("target", len(target), target.hex())
assert len(raw) == 2448 and len(target) == 2364 and target != raw

def refs(token):
    return [(p, k, s) for p, k, s in rel if token in s]

def show(op):
    print(hex(op.address), op.bytes.hex(), op.mnemonic, op.op_str or "-")

by = {i.address: i for i in code}
for addr, site, token, slots, callee in [
    (0x155c6e0, 0x1568eb9, "StringNtNtCsgEmfK2I1SDS_4core3fmt7Display", [0x64df720], "Formatter3pad"),
    (0x15ebba0, 0x1568ed2, "RF$T$u20$as$u20$core..fmt..Display", [0x64df720], "Formatter3pad"),
    (0x153e560, 0x15696ee, "into_iter..IntoIter", [0x64df4a0]*2, "_rjem_sdallocx"),
]:
    (pos, kind, sym), = refs(token)
    candidate = section(sym.removeprefix(".text."))
    assert all(callee in s for _, _, s in candidate[2])
    op = by[site]
    show(op)
    if op.mnemonic == "lea":
        assert kind == "R_X86_64_PC32" and site+op.size+op.disp == addr
    else:
        assert kind == "R_X86_64_PLT32" and op.mnemonic == "call" and op.op_str == hex(addr)
    compare(addr, candidate, slots)

relocs = run("readelf", "-rW", elf)
registry = Path("research/byte-windows.json").read_text(encoding="utf-8")
for slot, dest, token, count in [
    (0x64e1290, 0x5c9a530, "3env7args_os", 1),
    (0x64e1298, 0x5caa830, "4ArgsNtNt", 1),
    (0x64e12a0, 0x1681990, "7memrchr", 1),
    (0x64df6e8, 0x141e3a0, "12format_inner", 1),
    (0x64df480, 0x6355830, "_rjem_malloc", 3),
    (0x64df4a0, 0x635de30, "_rjem_sdallocx", 7),
    (0x64df720, 0x167fa70, "Formatter3pad", 0),
]:
    line, = re.findall(f"^{slot:016x} .*", relocs, re.M)
    print(line)
    assert line.split()[2:] == ["R_X86_64_RELATIVE", f"{dest:x}"]
    ops = [i for i in code if "rip" in i.op_str and i.address+i.size+i.disp == slot]
    for op in ops:
        show(op)
    print(token, len(ops), len(refs(token)))
    assert len(ops) == count
    if not token.startswith("_rjem"):
        buf, _ = body(dest)
        symbol = refs(token)[0][2] if count else section("RF$T$u20$as$u20$core..fmt..Display")[2][0][2]
        key = f'"start":{dest},"end":{dest+len(buf)},"target_body_sha256":"{sha(buf)}"'
        index = registry.index(key)
        assert symbol in registry[index-350:index].split('"label":')[-1]
        print("registered target", symbol)
    if count:
        assert len(refs(token)) == count
for i in code:
    if (i.op_str == "r15" and i.mnemonic == "call") or 0x1569539 <= i.address < 0x15695b1:
        show(i)
assert [i.address for i in code if i.op_str == "r15" and i.mnemonic == "call"] == [
    0x1568f08, 0x1568f37, 0x1569495, 0x156951c, 0x1569587]
assert by[0x1569570].op_str == "r14, 0x18"
assert by[0x15695a1].op_str == "rax, 3" and by[0x15695a5].op_str == "rsi, [rax + rax*2]"
