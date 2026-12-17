"""From the repository root. Never loads the target as executable code."""
import hashlib
from pathlib import Path
import platform
import re
import struct
import subprocess
import tempfile

import capstone

NODE = Path('artifacts/node/115/hl-node')
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def run(*args):
    return subprocess.check_output(args, text=True)


def read_target(start, end, calls):
    assert __debug__
    data = NODE.read_bytes()
    assert digest(data) == SHA
    print('RE-001 #3906 node115', SHA, platform.machine(), platform.system(),
          platform.python_version(), 'capstone', capstone.__version__)
    for tool in ('rustc', 'objdump', 'objcopy', 'readelf'):
        print(run(tool, '--version').splitlines()[0])
    section = next(l for l in run('readelf', '-SW', NODE).splitlines() if ' .text ' in l)
    print(section)
    assert section.split()[3:6] == ['0000000001419300', '1418300', '4fd7700']
    def read(a, b):
        assert 0x1419300 <= a < b <= 0x63f0a00
        return data[a-4096:b-4096]

    sites = [i for m in re.finditer(b'[\xe8\xe9]', read(0x1419300, 0x63f0a00))
             if (i := m.start()+0x1419300)+5+struct.unpack_from('<i', data, i-4095)[0] == start]
    assert sites == calls
    pending = {start, *sites}
    with subprocess.Popen(['readelf', '-wf', NODE], stdout=subprocess.PIPE, text=True) as proc:
        for line in proc.stdout:
            if ' FDE ' not in line:
                continue
            a, b = [int(v, 16) for v in line.split('pc=')[1].split('..')]
            points = {v for v in pending if a <= v < b}
            if not points:
                continue
            print(line.strip())
            ins = list(MD.disasm(read(a, b), a))
            assert ins[-1].address + ins[-1].size == b
            if start in points:
                assert (a, b) == (start, end)
            for op in ins:
                if op.address in sites:
                    assert op.mnemonic == ('jmp' if op.address == 0x5077d3a else 'call') and int(op.op_str, 16) == start
                    pending.remove(op.address)
                if a == start or any(-16 <= op.address-x <= 25 for x in points):
                    print(hex(op.address), op.bytes.hex(), op.mnemonic + (" " + op.op_str if op.op_str else ""))
            if a == start:
                pending.remove(start)
        assert proc.wait() == 0
    assert not pending
    body = read(start, end)
    print('target', len(body), digest(body))
    return body


packet = Path(__file__).parent
node, sha = NODE, digest
start = 0x56187a0
target = read_target(start, 0x5618886, [0x50581cd, 0x5058310, 0x5077d3a])
data = node.read_bytes()
linked = (packet.parents[1]/'RE-002-node115-zmij-source-link/linked-code.bin').read_bytes()
assert sha(linked) == '41eab7fbae05c1b6cd8729625af204eca4421b31206614d3568f8af5c0a183a2'
assert b"".join(data[a-4096:a-4096+n] for a,n in [(0x5d0e0a0,1050),(0x5d0e4c0,945),(0x5d0e880,603),(0x5d0eae0,628)]) == linked
print('zmij linked bodies', len(linked), sha(linked))
slots = {'00000000064e13d0': ['R_X86_64_RELATIVE','5d0e4c0'],
         '00000000064df508': ['R_X86_64_GLOB_DAT','0000000000000000','memcpy@GLIBC_2.14','+','0']}
for line in run('readelf','-rW',node).splitlines():
    if line[:16] in slots:
        print(line)
        assert line.split()[2:] == slots.pop(line[:16])
assert not slots

def build(extra):
    with tempfile.TemporaryDirectory() as tmp:
        lib, obj, binary, test = [Path(tmp)/s for s in ('libzmij.rlib','probe.o','code','test')]
        rust = ['rustc','--edition=2021','-O']
        run(*rust,'--crate-name=zmij','--crate-type=rlib',
            'src/node-runtime/vendor/zmij-1.0.23/src/lib.rs','-o',lib)
        cmd = rust + ['--extern','zmij='+str(lib),packet/'probe.rs']
        run(*cmd,'--crate-type=lib','--emit=obj','-o',obj)
        section, = [l.split()[1] for l in run('objdump','-h',obj).splitlines() if '.text._ZN5probe6number6append' in l]
        run('objcopy','-O','binary','-j',section,obj,binary)
        rel = run('objdump','-r','-j',section,obj).splitlines()[5:]
        if extra:
            run(*cmd,'--test','-o',test)
            print(run(test).split('finished in')[0].strip())
        return binary.read_bytes(), [r for r in rel if r]

raw, records = build(True)
assert build(False) == (raw, records)
print('raw',raw.hex())
assert len(raw) == len(target) and len(records) == 4
fields = {}
for row in records:
    print(row)
    offset, kind, symbol = row.split()
    assert symbol.endswith('-0x0000000000000004')
    if 'f64$u20$as$u20$zmij..private..Sealed$GT$20write_to_zmij_buffer' in symbol:
        dest = 0x64e13d0
    elif symbol.startswith('memcpy-'):
        dest = 0x64df508
    else:
        assert 'RawVecInner' in symbol and 'reserve21do_reserve_and_handle' in symbol
        dest = 0x5963a10
    assert kind == ('R_X86_64_PLT32' if dest == 0x5963a10 else 'R_X86_64_GOTPCREL')
    fields[int(offset,16)] = dest
assert list(fields.values()) == [0x64e13d0,0x64df508,0x5963a10,0x5963a10]

def place(source, wrong=None):
    code = bytearray(source)
    for offset, dest in fields.items():
        assert code[offset:offset+4] == bytes(4)
        struct.pack_into('<i', code, offset, dest+(wrong == offset)-start-offset-4)
    return code

placed = place(raw)
print('placed',placed.hex())
print('raw equal',sum(a == b for a,b in zip(raw,target)),len(raw))
assert placed == target
for off in fields:
    assert place(raw,off) != target
for i in range(len(target)):
    bad = placed.copy()
    bad[i] ^= 1
    assert bad != target
print('unmasked equal',len(target),'wrong destinations rejected',len(fields),
      'single-byte corruptions rejected',len(target))
