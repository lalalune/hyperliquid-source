"""RE-010 #3914. Read ELF data only. Compile and run independent Rust fixtures."""
from pathlib import Path
import runpy
import struct
import subprocess as sp
import tempfile
import hashlib
import capstone

HERE = Path(__file__).resolve().parent
prior = runpy.run_path(str(HERE.parent / 'inline-fields/replay.py'))
require, node = prior['require'], prior['NODE']
data = bytearray(Path(node).read_bytes())
require(hashlib.sha256(data).hexdigest() == prior['SHA'])
print('RE-010 #3914 node #115', prior['SHA'], 'capstone', capstone.__version__, flush=True)
frame = 'pc=0000000005378220..000000000537aa59'
require(sp.check_output(['readelf', '-wf', node], text=True).count(frame) == 1)
print(frame, flush=True)
rel = [line for line in sp.check_output(['readelf', '-Wr', node], text=True).splitlines()
       if line.startswith('00000000064df9f8 ')]
require(len(rel) == 1 and 'bcmp@GLIBC_2.2.5' in rel[0])
print(rel[0], flush=True)


def decode():
    log, _, routes = prior['extract'](data)
    require(log == (HERE.parent / 'inline-fields/target.txt').read_text())
    raw = data[0x163a10:0x163a28]
    require(struct.unpack('<QQq', raw) == (0x64df9f8, 11 << 32 | 6, 0))
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    start = 0x5379127
    ops = list(md.disasm(bytes(data[start-4096:0x5379152-4096]), start))
    call = ops[5]
    require(call.address + call.size + call.operands[0].mem.disp == 0x64df9f8)
    tags = sorted(t for t, va in routes.items() if va == start)
    return tags, [f'{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}' for i in ops]


tags, lines = decode()
print('equal raw tags', tags, flush=True)
print(*lines, sep='\n', flush=True)
for offset in [0x922128, 0x922308, 0x163a18, 0x537912a-4096, 0x5379141-4096, 0x5379148-4096]:
    data[offset] ^= 1
    try:
        changed = decode()
    except ValueError:
        changed = None
    data[offset] ^= 1
    require(changed != (tags, lines))
    print('rejected xor 1 at file offset', hex(offset), flush=True)

with tempfile.TemporaryDirectory(dir='work') as tmp:
    path = Path(tmp)
    source = Path('src/node115-slice20-equal/byte_slices.rs').resolve()
    test = path / 'test.rs'
    test.write_text(f'#[path="{source}"] mod model;\nconst TAGS: &[u64] = &{tags};\n' + r"""
fn main() {
    let mut checks = 0;
    for tag in (0..=134).chain([u64::MAX]) {
        if !TAGS.contains(&tag) {
            assert_eq!(model::compare(tag, &[], &[]), None);
            continue;
        }
        for len in [0,1,2,7,8,15,16,17,20,31,32,33,63,64,65,255,256,257] {
            let a: Vec<_> = (0..len).map(|i| (i * 37) as u8).collect();
            let mut b = a.clone();
            assert_eq!(model::compare(tag, &a, &b), Some(true));
            for i in 0..len {
                b[i] ^= 128;
                assert_eq!(model::compare(tag, &a, &b), Some(false));
                b[i] ^= 128;
            }
            b.push(0);
            assert_eq!(model::compare(tag, &a, &b), Some(false));
            assert_eq!(model::compare(tag, &b, &a), Some(false));
            checks += len + 3;
        }
    }
    println!("{checks} byte comparisons passed, {} unsupported tags", 136-TAGS.len());
}
""")
    sp.run(['rustc', '--edition=2024', '-O', test, '-o', path/'test'], check=True)
    sp.run([path/'test'], check=True)
