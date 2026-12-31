"""Whole-extent RE-007 comparison. No relocation mask or alignment credit."""
import hashlib
import io
import json
from pathlib import Path
import re
import struct
import subprocess as sp
import sys
import tempfile

import capstone
from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
NODE = Path('artifacts/node/115/hl-node')
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, END = 0x3bf6520, 0x3bf6945
DEST = [0x3c6d7b0, 0x64e95e8, 0x39094e0, 0x4715d00, 0x64df4a0, 0x3905a40,
        0x64df4a0, 0x390e190, 0x64df4a0, 0x39094e0, 0x46ee9d0, 0x64df4c0,
        0x3d0f040, 0x3d02c90, 0x63f0a50, 0x64df4c0, 0x64df4c0]


sys.path.insert(0, str(PACKET.parent / 'RE-007-risk-spot-price-route'))
from spot_object_witness import witnesses, verify_report

# Original records.json and the compiler definitions observed at two roots.
REPORT_SHA = '2947d57577567f4890ab0a6443dd53ba7870b9b8a4bbcaf7e92ff9c086c32638'
HELPERS = {
    83: ('17h6832b622b77def02E',
          'd2aaba45607a512bc963c034dbd9424f147f4bfca73dd72615c6a627f27fc04c',
          '7e55223afcd3b534531e72e8dab20ab495ed36deb72e4283776713ae5f465be5'),
    393: ('.llvm.1151075785844400930',
           '1d5e5073f6a546902c911d76211cc03a4596671c586b1a8046e01dabac360d10',
           '5ac60f2090167cec11e3bf4c3becb8a223a505d664b76fe4598a2d61c37ad822'),
    478: ('17h7d8397e08ea88efbE',
           'e8ebd827d1f36d7cfa5e5220610aa6370284d1589989363f48ac40166362d449',
           'ec88d86d2782736b2738265f665ab6e6c7b588b2731c06632623563805083628'),
    679: ('.llvm.1151075785844400930',
           'e6c50781bf32b426316924d7843e2161b764af55894e8cd17b7af0b18970d676',
           '5ac60f2090167cec11e3bf4c3becb8a223a505d664b76fe4598a2d61c37ad822'),
    919: ('.llvm.1151075785844400930',
           'fb892d4edbf15627876b5c80dcd096e18fec507fa92a19d07e0f784a33deb701',
           'd3c491e5668e504c3407e08fe61fac93a436c43e261a39bfa1db5d50c74c1614'),
}
HELPERS[999] = HELPERS[393]


def sha(data):
    return hashlib.sha256(data).hexdigest()


def build():
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        sp.run(['bash', PACKET / 'build.sh', tmp], check=True)
        found = []
        objects = {obj: ELFFile(io.BytesIO(obj.read_bytes()))
                   for obj in Path(tmp).glob('main.main.*.rcgu.o')}
        for obj, elf in objects.items():
            for sym in elf.get_section_by_name('.symtab').iter_symbols():
                if sym['st_info']['type'] != 'STT_FUNC' or '5prune17h' not in sym.name:
                    continue
                sec = elf.get_section(sym['st_shndx'])
                assert sym['st_value'] == 0 and sym['st_size'] == sec.data_size
                rel = elf.get_section_by_name('.rela' + sec.name)
                names = elf.get_section(rel['sh_link'])
                fields = []
                for r in rel.iter_relocations():
                    label = names.get_symbol(r['r_info_sym'])
                    name = label.name or elf.get_section(label['st_shndx']).name
                    fields.append([r['r_offset'], r['r_info_type'], r['r_addend'], name])
                cfi = sp.check_output(['readelf', '-wF', obj], text=True)
                key = f' pc={0:016x}..{sec.data_size:016x}\n'
                assert cfi.count(key) == 1
                source_rows = cfi.split(key)[1].split('\n\n')[0].splitlines()
                found.append((sec.data(), fields, source_rows, witnesses(objects.values(), elf, sec, HELPERS)))
        result, = found
        return result


def decode(body, start):
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    insns = list(cs.disasm(body, start))
    assert sum(i.size for i in insns) == len(body)
    return insns


def calls(body):
    result = []
    for i in decode(body, START):
        if i.mnemonic == 'call':
            assert i.bytes.startswith((b'\xe8', b'\xff\x15'))
            result.append(i.address + i.size + int.from_bytes(i.bytes[-4:], 'little', signed=True))
    return result


def main():
    assert __debug__
    data = NODE.read_bytes()
    assert sha(data) == SHA
    elf = ELFFile(io.BytesIO(data))

    def read(va, n):
        off, = elf.address_offsets(va, n)
        return data[off:off+n]

    fdes = sp.check_output(['readelf', '-wF', NODE], text=True)
    key = f' pc={START:016x}..{END:016x}\n'
    assert fdes.count(key) == 1
    rows = fdes.split(key)[1].split('\n\n')[0].splitlines()
    dynamic = sp.check_output(['readelf', '-Wr', NODE], text=True)
    for slot, dest in [(0x64e7910, START), (0x64e95e8, 0x46dc2d0),
                       (0x64df4a0, 0x635de30), (0x64df4c0, 0x1680cab)]:
        assert re.search(fr'^{slot:016x} +0+8 +R_X86_64_RELATIVE +{dest:x}$', dynamic, re.M)
    for site in [0x2be44ff, 0x54aeca3, 0x54bb52f]:
        assert read(site, 6) == b'\xff\x15' + struct.pack('<i', 0x64e7910-site-6)
    for site, dst in [(0x3c6d7f0, 0x3d9e390), (0x3d9e425, 0x3ebfb40),
                      (0x3ebfbb9, 0x3914f90), (0x391501b, 0x3ce9c80),
                      (0x391504f, 0x3d22800), (0x3915139, 0x3ee6740),
                      (0x4715e8c, 0x3ed5de0)]:
        assert read(site, 5) == b'\xe8' + struct.pack('<i', dst-site-5)
    for va, expected in [(0x3914fc8,'imul rbp, rdx, 0x70'), (0x3915020,'cmp qword ptr [r15 + 0x18], 0'),
                         (0x391505c,'or rax, qword ptr [r15 + 0x40]'),
                         (0x3915081,'imul r12, rax, 0x510'), (0x39150c2,'je 0x3915143'),
                         (0x3c6d83b,'cmp rdx, 0x40'), (0x3c6d83f,'jbe 0x3c6d87a'),
                         (0x3ce9ebc,'cmp rax, 0x20'), (0x3ee67cb,'imul rdi, rdi, 0x98'), (0x3ed5f2a,'dec r14'),
                         (0x3ed5f2d,'imul rsi, r14, 0x70')]:
        i = next(capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64).disasm(read(va,15),va))
        assert i.mnemonic+' '+i.op_str == expected, (hex(va), i.op_str)
    target = read(START, END-START)
    assert calls(target) == DEST
    print('RE-007', SHA, 'capstone', capstone.__version__, flush=True)
    built = build()
    assert built == build()
    body, fields, source_rows, helpers = built
    assert len(rows) == len(source_rows) == 17
    assert rows[8].split()[1] == 'rsp+336' and source_rows[8].split()[1] == 'rsp+416'
    report = ('\n'.join(line.rstrip() for line in source_rows)+'\n').encode()
    if sys.argv[1:] == ['--write']:
        (PACKET/'source-cfi.txt').write_bytes(report)
    assert (PACKET/'source-cfi.txt').read_bytes() == report
    print('16 CFI rows each, main CFA source rsp+416 target rsp+336')
    ops = decode(body, 0)
    assert [i.address+i.size-4 for i in ops if i.mnemonic == 'call'] == [r[0] for r in fields]
    assert len(body) != len(target)
    print('two equal builds, extent mismatch',len(body),'vs',len(target))
    print('target destinations',*[hex(x) for x in DEST])
    print('source RELA fields',len(fields))
    print('instructions',len(ops),'vs',len(decode(target,START)))
    for offset in (0x40+1, 0x1cb+1, len(target)-1):
        bad = bytearray(target)
        bad[offset] ^= 1
        assert calls(bad) != DEST
        print('rejected call displacement at', hex(START+offset))
    assert f' pc={START+1:016x}..{END:016x}\n' not in fdes
    print('rejected shifted start')
    result = dict(start=START, end=END, target_sha256=SHA, target_body_sha256=sha(target),
                  source_body_sha256=sha(body), source_length=len(body), target_cfi=rows,
                  target_calls=list(map(hex, DEST)), source_rela=fields, mode='extent-mismatch')
    result = verify_report(result, helpers, HELPERS, REPORT_SHA)
    for name, payload in [('prune.bin',body),('records.json',(json.dumps(result,indent=2, sort_keys=True)+'\n').encode())]:
        if sys.argv[1:] == ['--write']:
            (PACKET / name).write_bytes(payload)
        assert (PACKET / name).read_bytes() == payload
        print(name,sha(payload))


if __name__ == '__main__':
    main()
