"""Read rustc-generated layout constants without executing any binary."""
import hashlib
import json
from pathlib import Path
import struct
import sys
sys.path.insert(0,str(Path.cwd()/'tools'))
import unwind_compare_115 as elf

HERE = Path(__file__).resolve().parent
KEYS = 'dp du o os pmmt pmmu e pmv pma r p n b bog pmdl pml uobc ubgl ubul bwo mbs u'.split()


def need(ok,why):
    if not ok:
        raise ValueError(why)


def digest(b):
    return hashlib.sha256(b).hexdigest()


def encode(x):
    return (json.dumps(x,indent=2)+'\n').encode()


def capture(path):
    data = path.read_bytes()
    obj = elf.Object(data)
    arrays = {}
    for i in range(len(obj.sh)):
        name = obj.section_name(i)
        if not name.startswith('.data.rel.ro.'):
            continue
        sym = name.split('.')[-1]
        raw = obj.section(i)
        need(len(raw) == 16 and raw[:8] == bytes(8), 'static slice')
        count = struct.unpack_from('<Q',raw,8)[0]
        k, idx, add = obj.relocations(i)[0]
        _, _, sec, at, _ = obj.syms[idx]
        need(k == 1 and at+add >= 0 and obj.section_name(sec).startswith('.rodata.'), 'R_X86_64_64')
        numbers = struct.unpack_from('<'+'Q'*count,obj.section(sec),at+add)
        arrays[sym] = list(numbers)
    need(set(arrays) == set('TYPED SAME PLAIN TAGGED BYTES RAW_TIME GUARD LIMIT COUNTER BACKSTOP RESERVES'.split()),
         'compiler layout list')
    return encode(dict(object_sha256=digest(data), arrays=arrays))


if __name__ == '__main__':
    projection = capture(Path(sys.argv[1]))
    if len(sys.argv) > 2:
        Path(sys.argv[2]).write_bytes(projection)
    else:
        need(projection == (HERE/'layout.json').read_bytes(), 'Rust layout projection changed')
    print('compiler projection',digest(projection))
