"""Compare complete slot scans, retaining mismatches and both exceptional paths."""
import argparse
import json
from pathlib import Path
import re
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT/'research/work-items/RE-009-i3910-account-batch'))
import census as batch
from check import SHA, addresses, frame, one, require, sha, word
from visitor import data, function, read, rows, secs

START, SIZE = 0x3d4a1f0, 1097
GROW, RELEASE = 0x3d4a4b0, 0x3d4a5b6
batch.NAMES[START] = '4scan17h'
md = Cs(CS_ARCH_X86, CS_MODE_64)
dyn, resume = addresses(data, secs)
native = read(START, SIZE)
a = one(r['fde'] for r in rows if r['start'] == START)
fde = read(a, 4+word(read(a, 4), 0))
require(a+8+word(fde, 8) == START and word(fde, 12) == SIZE and fde[16] == 4, 'FDE')
lsda = a+17+word(fde, 17)
cie = a+4-word(fde, 4)
tc = read(cie, 4+word(read(cie, 4), 0))
require(dyn[cie+19+word(tc, 19)] == ('relative', 0x5cad7b0), 'personality')
caller = read(0x3c27d33, 5)
require(caller[0] == 232 and 0x3c27d38+word(caller, 1) == START, 'LtHash call')
tins = list(md.disasm(native, START))
require(sum(i.size for i in tins) == SIZE, 'decode')
# Keys are target destinations, except for the one PC-relative Location.
names = {0x44e5db0:'6concat17h', 0x3d48180:'6decode17h', 0x43bbdb0:'8grow_one17h',
         0x46f4390:'6status17h', 0x3d57b50:'13release_error17h', 0x3d55df0:'DBRawIterator',
         0x3d55e60:'..vec..Vec', 0x46eccb0:'ReadOptions', resume:'_Unwind_Resume',
         0x635de30:'_rjem_sdallocx', 0x1680cab:'panic_in_cleanup'}


def binding(t, symbol):
    dest = t.address+t.size+word(t.bytes, t.size-4)
    if t.mnemonic == 'lea':
        require(dest == 0x64938a8 and symbol.startswith('anon.'), 'diagnostic')
        return dest, 'Location'
    require(t.mnemonic == 'call', 'call reference')
    child = dest
    if t.bytes[:2] == b'\xff\x15':
        _, child = dyn[dest]
    name = names.get(child, child)
    if isinstance(name, int):
        # Check the C entry points and unwrap failure via the pinned registry.
        label = windows[child]['label']
        require(symbol in label, 'callee '+label+' vs '+symbol)
    else:
        require(name in symbol, 'symbol '+symbol)
    return dest, hex(child) if isinstance(child, int) else child


def compare(folder, expected):
    name, eh = one(batch.find(folder, START))
    raw, refs, src, ls = function(folder, name)
    pos = eh.index(src)
    oc = frame(eh, pos+4-word(src, 4))
    require(tc[:19]+bytes(4)+tc[23:] == oc and src[16] == 4, 'CIE')
    require(word(src, 12) == len(raw) and len(ls) == 72, 'object FDE or LSDA')
    fields, changes, branches = instructions(raw, refs)
    for bad, reason in [(raw[1:], 'shift'), (raw[:-1], 'truncation'),
                        (bytes([raw[0]^1])+raw[1:], 'opcode'),
                        (raw[:0x50]+bytes([1])+raw[0x51:], 'object field')]:
        try:
            instructions(bad, refs)
        except (ValueError, KeyError):
            continue
        raise ValueError(reason+' accepted')
    require(changes == expected, 'site set')
    require(len(raw) == SIZE + int(RELEASE in changes) - int(GROW in changes), 'extent')
    require(ls != read(lsda, 72), 'exception mismatch expected')
    equal = sum(x == y for x, y in zip(raw, native)) if len(raw) == SIZE else None
    print(folder.name, 'extent', len(raw), 'raw equal', equal, 'branches', branches,
          'call differences', [hex(x) for x in changes], 'CFI equal', src[21:] == fde[21:])
    return dict(symbol=name, body=raw.hex(), sha256=sha(raw), fde=src.hex(), lsda=ls.hex(),
                raw_equal=equal, fields=fields, call_changes=list(map(hex, changes)))


def instructions(raw, refs):
    ins = list(md.disasm(raw, 0))
    require(sum(i.size for i in ins) == len(raw) and len(ins) == len(tins), 'instruction count')
    src_indices = {i.address:k for k,i in enumerate(ins)}
    dst_indices = {i.address:k for k,i in enumerate(tins)}
    fields, changes = [], []
    branches = 0
    for s,t in zip(ins, tins):
        off = s.address+s.size-4
        if off in refs:
            symbol, kind, add = refs[off]
            require(add == -4 and s.bytes[-4:] == bytes(4), 'RELA')
            dest, child = binding(t, symbol)
            require(s.mnemonic == t.mnemonic and kind == (2 if s.mnemonic == 'lea'
                    else 4 if s.bytes[0] == 232 else 9), 'reference kind')
            if s.bytes[:-4] != t.bytes[:-4]:
                require({bytes(s.bytes[:-4]), bytes(t.bytes[:-4])} == {b'\xe8', b'\xff\x15'},
                        'unexplained opcode')
                changes.append(t.address)
            fields.append(dict(offset=off, symbol=re.sub(r'\.llvm\.\d+$', '', symbol),
                               kind=kind, addend=add, pc=hex(t.address), dest=hex(dest), child=child))
        elif s.mnemonic.startswith('j'):
            require(s.mnemonic == t.mnemonic and s.size == t.size and
                    src_indices[int(s.op_str, 16)] == dst_indices[int(t.op_str, 16)], 'branch')
            branches += 1
        else:
            require(s.bytes == t.bytes, 'unexplained change '+hex(t.address))
    require(len(fields) == len(refs) == 30 and branches == 20, 'field and branch counts')
    return fields, changes, branches


if __name__ == '__main__':
    ap = argparse.ArgumentParser()
    ap.add_argument('build', type=Path)
    ap.add_argument('--write', action='store_true')
    args = ap.parse_args()
    print('RE-009 #3910 node #115', SHA)
    print(hex(START), 'extent', SIZE, 'instructions', len(tins), 'FDE', hex(a), 'LSDA', hex(lsda))
    windows = {w['start']:w for w in batch.prior.load_registry(ROOT)['windows'] if w['target']=='node115'}
    variants = {k:compare(args.build/k, v) for k,v in
                [('split', [RELEASE]), ('local', [GROW]), ('both', [GROW, RELEASE])]}
    print('Rejected shift, truncation, first opcode and nonzero RELA input in each build')
    doc = dict(target_sha256=SHA, start=START, end=START+SIZE, body=native.hex(), sha256=sha(native),
               fde=fde.hex(), cie=tc.hex(), lsda=read(lsda, 72).hex(), variants=variants)
    result = (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode()
    file = HERE/'comparison.json'
    if args.write:
        file.write_bytes(result)
    require(file.read_bytes() == result, 'comparison changed')
    print('No matching scan. No registration.', sha(result))
