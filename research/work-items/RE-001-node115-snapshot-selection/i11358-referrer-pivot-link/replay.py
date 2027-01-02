"""Build independent Rust only. Compare complete linked symbol to #115 FDE."""
from hashlib import sha256
from pathlib import Path
from subprocess import check_output
from tempfile import TemporaryDirectory
import runpy

here = Path(__file__).resolve().parent
lib = runpy.run_path(str(here.parent/'i11358-referrer-merge-order/replay.py'))
pivot = 0x4e66000
for f in (0xf2da70, 0xf2f3cc, 0xf309a4):
    lib['frame'](f)
target = lib['bodies'][pivot]
lib['show'](pivot, pivot+len(target))
for a in (0x4e73dd9, 0x4e914b9):
    i = lib['ins'][a]
    if not (i.mnemonic == 'call' and i.operands[0].imm == pivot):
        raise AssertionError()
    lib['show'](a, a+i.size)


def run(*args):
    return check_output(args, text=True)


for tool in ('rustc', 'ld', 'objcopy'):
    print(run(tool, '--version').splitlines()[0])


def build(source, got=0x64dfb50):
    with TemporaryDirectory(dir='work') as tmp:
        src, obj, so, raw = [Path(tmp)/('pivot.'+ext) for ext in ('rs','o','so','bin')]
        src.write_text(source)
        run('rustc','-O','-Ccodegen-units=1','--crate-type','lib','--emit=obj',src,'-o',obj)
        run('ld','-shared','--section-start=.text='+hex(pivot),
            '--section-start=.got='+hex(got),obj,'-o',so)
        symbol, = [l for l in run('nm','-S',so).splitlines() if '6sample17h' in l]
        address, size, kind, name = symbol.split()
        if not (int(address,16) == pivot and kind == 't'):
            raise AssertionError()
        rel, = [l for l in run('readelf','-Wr',so).splitlines() if 'R_X86_' in l]
        if not (int(rel.split()[0],16) == got and rel.split()[2:] == [
            'R_X86_64_GLOB_DAT','0000000000000000','memcmp','+','0']):
            raise AssertionError()
        run('objcopy','-O','binary','-j','.text',so,raw)
        data = raw.read_bytes()[:int(size,16)]
        if not (len(data) == int(size,16)):
            raise AssertionError()
        print(symbol, rel, sha256(data).hexdigest(), data.hex())
        return data


def diff(data):
    if not (len(data) == len(target)):
        raise AssertionError()
    offsets = [k for k,(a,b) in enumerate(zip(data,target)) if a != b]
    print('different offsets', offsets)
    return offsets


src = (here/'pivot.rs').read_text()
if not (diff(build(src.replace('width >> 3 > 0','width >= 8'))) == [23,24]):
    raise AssertionError()
one = build(src)
if not (one == build(src) and diff(one) == []):
    raise AssertionError()
if not (diff(build(src,0x64dfb58)) == [121,172]):
    raise AssertionError()
for k in (0x3f,0x7e,0xb4):
    changed = bytearray(one)
    changed[k] ^= 1
    if not (diff(changed) == [k]):
        raise AssertionError()
print('203/203 linked raw bytes, two builds, wrong GOT and three bit flips rejected')
