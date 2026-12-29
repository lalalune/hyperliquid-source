"""RE-002 offline Chrono ordinal table comparison."""
import datetime
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import tempfile

import capstone

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
STARTS = (0x150e1d0, 0x17514e0, 0x2e41fb0, 0x41cae90, 0x473c830, 0x4ee55d0)
RUST = b"""
#![no_std]
#[link_section=".rodata.ordinal"]
static OFFSETS: [u8;733] = {
    let mut out = [0;733];
    let mut common = 0;
    while common < 2 {
        let mut ordinal = 1;
        let mut m = 1;
        while m <= 12 {
            let days = match m {
                2 => 29-common,
                4|6|9|11 => 30,
                _ => 31,
            };
            let mut d = 1;
            while d <= days {
                out[2*ordinal+common] = (2*(32*m+d-ordinal)) as u8;
                ordinal += 1;
                d += 1;
            }
            m += 1;
        }
        common += 1;
    }
    out
};
#[no_mangle]
pub fn packed(i:u16) -> u32 {
    if i > 732 { return 0; }

    (i as u32 + OFFSETS[i as usize] as u32) >> 6
}
"""


def build():
    with tempfile.TemporaryDirectory(dir="work") as d:
        def run(*args, **kw):
            return subprocess.check_output(args, cwd=d, **kw)
        run("rustc", "--crate-type=lib", "--emit=obj", "-O", "-o", "o", "-", input=RUST)
        listing = run("objdump", "-dr", "o").decode()
        run("objcopy", "--dump-section", ".rodata.ordinal=data",
            "--dump-section", ".text.packed=text", "o")
        return listing, *(Path(d, f).read_bytes() for f in ("o", "data", "text"))


def digest(b):
    return hashlib.sha256(b).hexdigest()


def main():
    assert __debug__
    node = Path("artifacts/node/115/hl-node").read_bytes()
    assert digest(node) == SHA
    assert json.loads(Path("work/index/node-115-fde.json").read_text(encoding="utf-8"))["binary_sha256"] == SHA
    rows = {int(r[0], 16): r for r in (line.split() for line in
            Path("work/index/node-115-fde.tsv").read_text(encoding="utf-8").splitlines()[1:])}
    result = build()
    assert result == build()
    listing, obj, data, code = result
    assert "10: R_X86_64_PC32\t.rodata.ordinal-0x4" in listing
    assert code[16:20] == bytes(4)
    assert len(data) == 733 and data[:2] == bytes(2)
    for i in range(2, 733):
        day = datetime.date(2000 + i % 2, 1, 1) + datetime.timedelta(days=i//2-1)
        assert i + data[i] == 64*day.month + 2*day.day + i%2
    assert data[120] != data[121]
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    windows = []
    for start in STARTS:
        row = rows[start]
        end = int(row[1], 16)
        assert end-start == 14641 and row[3] == ".text"
        ins = list(cs.disasm(node[start-4096:end-4096], start))
        assert ins[-1].address + ins[-1].size == end
        sites = []
        for j, op in enumerate(ins):
            if op.mnemonic != "lea" or not op.op_str.startswith("rcx, [rip"):
                continue
            cmp, branch = ins[j-2:j]
            if (cmp.op_str, branch.mnemonic) not in (("eax, 0x2dc", "ja"), ("eax, 0x2dd", "jae")):
                continue
            assert cmp.mnemonic == "cmp"
            load = ins[j+1]
            assert load.mnemonic == "movzx" and "byte ptr [rax + rcx]" in load.op_str
            addr = op.address + op.size + op.disp
            assert 0x430400 <= addr <= 0xb9ea40-len(data)
            raw = node[addr:addr+733]
            assert data == raw
            assert op.disp_offset == 3 and op.size == 7
            place = op.address + 3
            assert struct.pack("<i", addr-4-place) == op.bytes[3:]
            assert code[13:16] != op.bytes[:3]
            sites.append(dict(va=hex(op.address), dest=addr, pc32=op.bytes[3:].hex(),
                              trace=[f"{x.address:x} {x.bytes.hex()} {x.mnemonic} {x.op_str}"
                                     for x in ins[j-2:j+6]]))
        assert len(sites) == 6 and len({s["dest"] for s in sites}) == 1
        addr = sites[0]["dest"]
        for k in (0, 120, 732):
            corrupt = bytearray(node[addr:addr+733])
            corrupt[k] ^= 1
            assert corrupt != data
        assert all(node[addr+k:addr+k+733] != data for k in (-1, 1))
        windows.append(dict(fde=[hex(start), hex(end), row[4]], address=addr,
                            size=len(data), target_body_sha256=digest(node[addr:addr+733]), sites=sites))
    assert len({w["address"] for w in windows}) == 6
    for j, w in enumerate(windows):
        wrong = windows[j-1]["address"]
        for s in w["sites"]:
            assert struct.pack("<i", wrong-int(s["va"], 16)-7).hex() != s["pc32"]
    Path(__file__).with_name("ordinal.hex").write_text(data.hex()+"\n", encoding="utf-8")
    print(json.dumps(dict(node115=SHA, builds=2, rust=digest(RUST), object=digest(obj),
                          compiled=digest(data), listing=listing, calendar_days=731,
                          rejected_data_controls=30, rejected_wrong_copy=36, windows=windows), indent=2))


if __name__ == "__main__":
    main()
