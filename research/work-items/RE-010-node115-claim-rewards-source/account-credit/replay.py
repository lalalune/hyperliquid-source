"""Run from repo root. Read ELF data only. Compile and test independent Rust."""
import hashlib
import random
import subprocess
import sys
import tempfile
from pathlib import Path

import capstone

sys.path.insert(0, "tools")
from x86_115 import load_image, SHA256

assert __debug__ and SHA256 == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
image = load_image()
print(SHA256, sys.version.split()[0], capstone.__version__, flush=True)
decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
decoder.detail = True
ins = {}


def read(va, size):
    off = image.offset(va)
    return image.blob[off:off + size]


for start, end in [(0x54e3030, 0x54e3736), (0x434f790, 0x434f901)]:
    assert image.exact_fde(start) == (start, end)
    raw = read(start, end - start)
    print(hex(start), hex(end), hashlib.sha256(raw).hexdigest())
    for i in decoder.disasm(raw, start):
        ins[i.address] = i
        if start == 0x434f790 or 0x54e325e <= i.address < 0x54e342c or 0x54e35c1 <= i.address < 0x54e35e9:
            print(f"{i.address:#x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())
    assert i.address + i.size == end

for va in [0x550b25c, 0x55fb3e7]:
    i = next(decoder.disasm(read(va, 5), va))
    assert i.mnemonic == 'call' and i.operands[0].imm == 0x54e3030
    print(hex(va), i.bytes.hex(), i.op_str)

for va, dest in [(0x54e3298, 0x434f790), (0x434f7f3, 0x63efec0), (0x54e35ca, 0x4524e40)]:
    i = ins[va]
    slot = va + i.size + i.disp
    assert i.mnemonic == "call" and image.relative()[slot] == dest
    print(hex(va), hex(slot), hex(dest))

name = read(0x54e3316 + ins[0x54e3310].disp, 4)
print("exemption", name.hex())
limit, cap, hundred, ten_k = [ins[a].operands[1].imm for a in
    (0x434f832, 0x54e3318, 0x54e32c9, 0x54e3404)]
assert name == b'HYPE' and ins[0x434f83f].mnemonic == 'setb'
assert ins[0x54e3325].mnemonic == 'cmovae' and ins[0x54e3422].mnemonic == 'jo'
assert read(0x54e328f, 2).hex() == '31c9'
rng = random.Random(3924)
top = (1 << 64) - 1
cases = []
for key in range(3):
    for token in [name, name.lower(), name + b'X', name[:-1]]:
        for q in [0, 9999, 10000, cap-1, cap, cap+10000, limit-1, limit, limit+1]:
            cases.append((key, q, 100, 0, token, -9))
        for exp in range(20):
            for amount in [top, rng.getrandbits(64), 1000000, 999999]:
                for mark in [0, 1, top, 10**exp]:
                    cases.append((key, amount, mark, exp, token, rng.choice([0, -(1<<63), (1<<63)-2])))


def expected(row, bound=limit, exempt=name):
    key, amount, mark, exp, token, old = row
    if not key:
        v = ((amount >> 2) * hundred) >> 66
    else:
        v = amount * mark // (100 * 10**exp)
        if v >= bound:
            v = 0
        if key != 1 and token != exempt:
            v = min(v, cap)
    return min((1<<63)-1, old + ((v * ten_k) >> 75))


for mutant in [dict(bound=limit+1), dict(exempt=name.lower())]:
    count = sum(expected(c) != expected(c, **mutant) for c in cases)
    assert count
    print("distinguishing cases", mutant, count)

with tempfile.TemporaryDirectory() as tmp:
    lib = tmp + '/libclaim.rlib'
    subprocess.run(['rustc', '--edition=2024', '--crate-type=rlib', '--crate-name=claim',
                    '-O', 'src/node115-claim-rewards/lib.rs', '-o', lib], check=True)
    subprocess.run(['rustc', '--edition=2024', '--extern', 'claim='+lib, '-O', '-',
                    '-o', tmp+'/test'], input=r"""
use claim::{credit_account, Metadata};
fn main() {
    for line in std::io::stdin().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace();
        let mut next = || fields.next().unwrap().parse::<u64>().unwrap();
        let pair = (next(), next());
        let mark = next();
        let width = next() as u8;
        let name = fields.next().unwrap().as_bytes();
        let mut word = fields.next().unwrap().parse::<i64>().unwrap();
        credit_account(&mut word, pair, mark, name, &[Metadata{width, decimals:0};3]).unwrap();
        println!("{word}");
    }
}
""", text=True, check=True)
    rows = ''.join(f"{k} {a} {m} {e} {t.decode()} {w}\n" for k,a,m,e,t,w in cases)
    result = subprocess.check_output([tmp+'/test'], input=rows, text=True)
    assert list(map(int, result.splitlines())) == list(map(expected, cases))
    print("matched", len(cases), "of", len(cases), hashlib.sha256(result.encode()).hexdigest())
