"""Static node #115 HTTP digit writer comparison, run from project root."""
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import tempfile

import capstone

RUST = b"""
#![no_std]
#[link_section=".rodata.codes"]
static CODES: [[u8;3];900] = {
 let mut out = [[0;3];900];
 let mut n = 100;
 while n < 1000 {
   out[n-100] = [48+(n/100) as u8,48+(n/10%10) as u8,48+(n%10) as u8];
   n+=1;
 }
 out
};
#[no_mangle]
// Safety: index in 0..900, dst valid for three writable bytes outside CODES.
pub unsafe fn digits(dst:*mut u8, index:u16) {
    let entry = CODES.get_unchecked(index as usize);
    core::ptr::copy_nonoverlapping(entry.as_ptr(), dst, 3);
}
"""
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def sha(b):
    return hashlib.sha256(b).hexdigest()


def build():
    with tempfile.TemporaryDirectory(dir="work") as d:
        def run(*args, **kw):
            return subprocess.check_output(args, cwd=d, **kw)
        run("rustc", "--crate-type=lib", "-O", "--emit=obj", "-o", "out.o", "-", input=RUST)
        listing = run("objdump", "-dr", "out.o").decode()
        assert listing.count("R_X86_64_") == 1 and "a: R_X86_64_PC32\t.rodata.codes-0x4" in listing
        run("objcopy", "--dump-section", ".rodata.codes=data", "--dump-section",
            ".text.digits=code", "out.o")
        return listing, *(Path(d, f).read_bytes() for f in ("out.o", "data", "code"))


def main():
    assert __debug__
    node = Path("artifacts/node/115/hl-node").read_bytes()
    assert sha(node) == SHA
    assert json.loads(Path("work/index/node-115-fde.json").read_text(encoding="utf-8"))["binary_sha256"] == SHA
    start, end = 0x2e5ef30, 0x2e61e64
    assert any(row.split()[:5] == [hex(start), hex(end), str(end-start), ".text", "0x11b4084"]
               for row in Path("work/index/node-115-fde.tsv").read_text(encoding="utf-8").splitlines())
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    seq = [i for i in cs.disasm(node[start-4096:end-4096], start)
           if 0x2e5f758 <= i.address < 0x2e5f7cf]
    assert seq[0].address == 0x2e5f758 and seq[-1].address + seq[-1].size == 0x2e5f7cf
    lea = next(i for i in seq if i.address == 0x2e5f7a3)
    dest = lea.address + lea.size + lea.disp
    assert dest == 0x61ac0b
    first = build()
    assert first == build()
    listing, obj, table, code = first
    raw = node[dest:dest+2700]
    assert raw == table == b"".join(str(n).encode() for n in range(100, 1000))
    Path(__file__).with_name("digits.txt").write_bytes(table)
    for i in (0, 1350, 2699):
        damaged = bytearray(raw)
        damaged[i] ^= 1
        assert damaged != table
    assert all(node[dest+i:dest+i+2700] != table for i in (-3, 3))
    other = 0x486995
    assert node[other:other+2700] == table
    site = lea.address - 4

    def link(addr):
        return code[3:10] + struct.pack("<i", addr-4-(site+7))

    native = node[site-4096:site-4096+11]
    assert link(dest) == native != link(other)
    assert code[22:26] == node[0x2e5f7b8-4096:0x2e5f7bc-4096]
    print(json.dumps(dict(node115=SHA, rust=sha(RUST), object=sha(obj), builds=2,
                          listing=listing, fde=[hex(start), hex(end), "0x11b4084"],
                          writer=[f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}" for i in seq],
                          relocated=link(dest).hex(), native=native.hex(), wrong_copy=link(other).hex(),
                          address=dest, size=len(table), target_body_sha256=sha(raw),
                          compiled_sha256=sha(table), rejected_data_controls=5), indent=2))


if __name__ == "__main__":
    main()
