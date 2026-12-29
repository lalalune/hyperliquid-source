"""Offline RE-002 i11363. Run from repository root with Python assertions enabled."""
import bisect
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import tempfile

import capstone

SOURCE = b"""
#![no_std]
#[link_section=".rodata.scale"]
static SCALE: [f64;256] = {
    let mut values = [1.0;256];
    let mut i = 1;
    while i < values.len() {
        values[i] = values[i-1] * 10.0;
        i += 1;
    }
    values
};
#[no_mangle]
pub fn divide(value:f64, decimal_places:u8) -> f64 {
    value / SCALE[decimal_places as usize]
}
"""
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
# One focused consumer per candidate, ordered by expected destination.
SITES = [0x22f5e7b, 0x2c8036c, 0x23dbb58, 0x2ed6061, 0x2f0f688,
         0x2becd4a, 0x37bf6cb, 0x2343e4f, 0x50bea4a, 0x514d6ca]


def digest(data):
    return hashlib.sha256(data).hexdigest()


def build(directory):
    def run(*args, **kw):
        return subprocess.check_output(args, cwd=directory, **kw)

    run("rustc", "--crate-type", "lib", "-O", "--emit=obj", "-o", "a.o", "-", input=SOURCE)
    rel = run("objdump", "-dr", "a.o").decode()
    assert rel.count("R_X86_64_") == 1 and "7: R_X86_64_PC32\t.rodata.scale-0x4" in rel
    run("objcopy", "--dump-section", ".rodata.scale=data", "--dump-section",
        ".text.divide=code", "a.o")
    return (rel, *(Path(directory, f).read_bytes() for f in ("a.o", "data", "code")))


def inspect(node, site, bounds):
    start, end, fde = bounds
    assert start <= site < end
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    instructions = list(decoder.disasm(node[start-4096:end-4096], start))
    index = next(i for i, ins in enumerate(instructions) if ins.address == site)
    seq = instructions[index:index + (3 if site == 0x2c8036c else 2)]
    lea, load = seq[0], seq[-1]
    assert lea.mnemonic == 'lea' and lea.operands[1].mem.base == capstone.x86.X86_REG_RIP
    mem = load.operands[1].mem
    assert load.mnemonic in ('divsd', 'movsd', 'movlpd') and load.operands[1].size == 8
    assert mem.base == lea.operands[0].reg and mem.index and mem.scale == 8 and not mem.disp
    assert all(mem.base not in i.regs_access()[1] for i in seq[1:-1])
    return dict(consumer=hex(site), extent=list(map(hex, bounds)), address=site+lea.size+lea.disp,
                instructions=[f'{i.bytes.hex()} {i.mnemonic} {i.op_str}' for i in seq])


def main():
    assert __debug__
    node = Path("artifacts/node/115/hl-node").read_bytes()
    assert digest(node) == DIGEST
    assert json.loads(Path("work/index/node-115-fde.json").read_text(encoding="utf-8"))["binary_sha256"] == DIGEST
    extents = []
    for row in Path("work/index/node-115-fde.tsv").read_text(encoding="utf-8").splitlines()[1:]:
        fields = row.split()
        extents.append(tuple(int(fields[i], 16) for i in (0, 1, 4)))
    with tempfile.TemporaryDirectory(dir="work") as a, tempfile.TemporaryDirectory(dir="work") as b:
        first = build(a)
        assert first == build(b)
    rel, obj, data, code = first
    assert len(data) == 2048
    windows = []
    for site in SITES:
        record = inspect(node, site, extents[bisect.bisect_right(extents, (site+1,))-1])
        address = record['address']
        assert 0x430400 <= address <= 0xb9ea40-len(data) and address % 8 == 0
        raw = node[address:address+len(data)]
        assert raw == data and node[address+8:address+8+len(data)] != data
        for i in (0, 8*25, 2047):
            corrupted = bytearray(raw)
            corrupted[i] ^= 1
            assert corrupted != data
        record.update(size=len(data), target_body_sha256=digest(raw))
        windows.append(record)
    assert node[0x430400:0xb9ea40].count(data) == len(set(w['address'] for w in windows)) == 10
    # PC32 uses the address of the relocated field, with addend -4.
    site = 0x50bea4a
    dest = windows[8]['address']
    def link(symbol):
        return code[4:7] + struct.pack('<i', symbol-4-(site+3)) + code[11:16]
    actual = node[site-4096:site-4096+12]
    assert link(dest) == actual and link(windows[9]['address']) != actual
    rounded_once = [i for i, (x,) in enumerate(struct.iter_unpack('<d', data)) if float(10**i) != x]
    assert rounded_once and data[:8] == struct.pack('<d', 1.) and data[-8:] == struct.pack('<d', 1e255)
    Path(__file__).with_name('scale.bin').write_bytes(data)
    print(json.dumps(dict(task="RE-002 #11363", node115=DIGEST, source=digest(SOURCE),
                          object=digest(obj), compiler_output=rel, data=digest(data),
                          linked=link(dest).hex(), native=actual.hex(), wrong_copy=link(windows[9]['address']).hex(),
                          single_round_differences=rounded_once, shifted_and_bit_controls_rejected=40,
                          raw_equal_bytes=10*len(data), windows=windows), indent=2))


if __name__ == '__main__':
    main()
