import re
def check_manifest():
    """Every file the manifest names must exist with its exact committed digest, and every
    packet evidence file must be named by the manifest, so tampering or truncating evidence fails."""
    manifest_path = Path(__file__).resolve().parent / 'MANIFEST.sha256'
    here = manifest_path.parent
    manifest = {}
    for line in manifest_path.read_text().splitlines():
        if not line.strip():
            continue
        digest, name = line.split(None, 1)
        name = name.lstrip('*').strip()
        if name in manifest:
            raise SystemExit('manifest lists %s twice' % name)
        if len(digest) != 64 or not re.fullmatch(r'[0-9a-f]{64}', digest):
            raise SystemExit('malformed manifest digest for %s' % name)
        path = here / name
        if not path.is_file():
            raise SystemExit('manifest names a missing file: %s' % name)
        if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            raise SystemExit('manifest digest mismatch for %s' % name)
        manifest[name] = digest
    for entry in sorted(here.iterdir()):
        if entry.is_file() and entry.name != 'MANIFEST.sha256' and entry.name not in manifest:
            raise SystemExit('packet file not named by MANIFEST.sha256: %s' % entry.name)
    return manifest


check_manifest()

"""Static #115 adapter-to-context projection and independent Rust comparison."""
import hashlib
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone as cs

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections
from fde_extents import eh_frame_records


def check(ok, label):
    if not ok:
        raise ValueError(label)


data = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
digest = hashlib.sha256(data).hexdigest()
check(digest == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'SHA')
print('RE-001 #3925 part-vaults-02 #115', digest, 'Capstone', cs.__version__)
sec = sections(data)
_, fdes = eh_frame_records(data, sec)


def read(addr, size):
    s, = [s for s in sec if s['type'] != 8 and s['address'] <= addr
          and addr + size <= s['address'] + s['size']]
    pos = s['offset'] + addr - s['address']
    return data[pos:pos + size]


md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
ins = {}
for start, end in [(0x2c3d6a0, 0x2c3e8ae), (0x44ae320, 0x44ae805),
                   (0x44ae810, 0x44af2e1), (0x2bdd3b0, 0x2bddab2),
                   (0x46dba10, 0x46dbb9f)]:
    f, = [f for f in fdes if f['start'] == start]
    check(f['end'] == end, 'FDE extent')
    print(f'FDE {start:#x}..{end:#x}')
    if start in (0x2c3d6a0, 0x44ae320):
        rows = list(md.disasm(read(start, end - start), start))
        check(rows[-1].address + rows[-1].size == end, 'decode')
        ins.update((r.address, r) for r in rows)

for a, b in [(0x2c3d6b1, 0x2c3d6b7), (0x2c3d7b3, 0x2c3d7b8),
             (0x2c3d94c, 0x2c3d951), (0x2c3db1c, 0x2c3db35),
             (0x2c3db64, 0x2c3dc44), (0x44ae32a, 0x44ae347),
             (0x44ae3bc, 0x44ae3c0), (0x44ae425, 0x44ae429),
             (0x44ae48e, 0x44ae5b3)]:
    while a < b:
        i = ins[a]
        print(f'{a:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}')
        a += i.size
    check(a == b, 'instruction boundary')


def rip(i, operand):
    mem = i.operands[operand].mem
    check(mem.base == cs.x86.X86_REG_RIP, 'RIP base')
    return i.address + i.size + mem.disp


rela, = [s for s in sec if s['name'] == '.rela.dyn']
slots = {slot: (info, target) for slot, info, target in
         struct.iter_unpack('<QQq', read(rela['address'], rela['size']))
         if slot in (0x64e7b90, 0x64e7bb0)}
for site, target in [(0x2c3dc3e, 0x44ae320), (0x44ae5ad, 0x44ae810)]:
    slot = rip(ins[site], 0)
    check(ins[site].mnemonic == 'call' and slots[slot] == (8, target), 'call relocation')
    print(f'{site:#x} -> RELATIVE {slot:#x} -> {target:#x}')

for site, op, dest in [(0x2c3db33, 'jne', 0x2c3db64), (0x2c3db8d, 'je', 0x2c3e696),
                       (0x44ae430, 'jb', 0x44ae48e), (0x44ae492, 'jbe', 0x44ae65e),
                       (0x44ae4f6, 'jne', 0x44ae500)]:
    i = ins[site]
    check(i.mnemonic == op and i.operands[0].imm == dest and dest in ins, 'CFG edge')
    print(f'{site:#x} {op} {dest:#x} fallthrough {site+i.size:#x}')

base = ins[0x44ae596].operands[1].mem.disp
check(base == 0xc8 and ins[0x44ae32a].operands[1].imm + 6*8 + 8 ==
      ins[0x44ae4a0].operands[1].mem.disp == 0x320, 'first stack argument')
check(ins[0x2c3dc0f].operands[1].mem.disp == ins[0x2c3db7d].operands[0].mem.disp
      == ins[0x2c3db72].operands[0].mem.disp - 8, 'snapshot pointer')
table = rip(ins[0x44ae4b1], 1)
commission = read(rip(ins[0x44ae4f8], 1), 8)
check(ins[0x44ae4ad].mnemonic == 'sete' and ins[0x44ae4b8].operands[1].mem.scale == 8,
      'selector indexing')
print('lockup table', read(table, 16).hex(), 'commission', commission.hex())


def projection(compare):
    result = bytearray()
    for selector in range(256):
        ctx = bytearray([0xcc] * 0xb8)

        def put(site, value):
            dst = ins[site].operands[0]
            offset = dst.mem.disp - base
            check(dst.mem.base == cs.x86.X86_REG_RSP and dst.size == len(value), 'store')
            ctx[offset:offset+dst.size] = value

        closure = bytearray(i ^ selector for i in range(64))
        struct.pack_into('<Q', closure, 32, 3 + selector % 48)
        struct.pack_into('<Q', closure, 56, 10 + selector % 241)
        for load, store in [(0x44ae337, 0x44ae4bd), (0x44ae33b, 0x44ae4c5),
                            (0x44ae3bc, 0x44ae4cd), (0x44ae33f, 0x44ae4d5),
                            (0x44ae343, 0x44ae4dd), (0x44ae425, 0x44ae4e5)]:
            src = ins[load].operands[1]
            put(store, closure[src.mem.disp:src.mem.disp + src.size])
        for store in (0x44ae542, 0x44ae54e, 0x44ae57f):
            dst, val = ins[store].operands
            put(store, val.imm.to_bytes(dst.size, 'little'))
        put(0x44ae55d, bytes(16))
        put(0x44ae565, commission)
        put(0x44ae56e, read(table + 8 * (selector == compare.operands[1].imm), 8))
        for load, store in [(0x2c3db79, 0x44ae50e), (0x2c3db6e, 0x44ae504)]:
            src = ins[load].operands[1]
            put(store, bytes((selector + src.mem.disp - 0x60 + i) % 256 for i in range(src.size)))
        put(0x44ae577, bytes(8))
        put(0x44ae51a, b'\xbb' * 16)
        put(0x44ae526, b'\xbb' * 4)
        put(0x44ae530, b'\xaa' * 4)
        put(0x44ae53a, b'\xaa' * 16)
        result.extend(ctx)
    return result


crate = ROOT / 'src/node115-vault-create-context'
with tempfile.TemporaryDirectory(dir=ROOT / 'work') as tmp:
    build = Path(tmp)
    subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--offline', '--locked', '-j2',
                    '--manifest-path', crate / 'Cargo.toml', '--target-dir', build], check=True)
    lib = build / 'release/libnode115_vault_create_context.rlib'
    subprocess.run(['rustc', '+1.95.0', '--edition=2021', HERE / 'probe.rs', '--extern',
                    f'node115_vault_create_context={lib}', '-o', build / 'probe'], check=True)
    actual = subprocess.check_output([build / 'probe'])

cmp_ins = ins[0x44ae4aa]
check(actual == projection(cmp_ins), 'Rust context mismatch')
print('256 x 184 bytes equal, SHA256', hashlib.sha256(actual).hexdigest())
bad = bytearray(cmp_ins.bytes)
bad[-1] ^= 1
mutant, = md.disasm(bytes(bad), cmp_ins.address)
changed = projection(mutant)
failed = [i for i in range(256) if actual[i*184:(i+1)*184] != changed[i*184:(i+1)*184]]
check(failed == [2, 3], 'mutant escaped')
print('0x44ae4aa corrupted', bad.hex(), mutant.mnemonic, mutant.op_str, 'mismatches', failed)
