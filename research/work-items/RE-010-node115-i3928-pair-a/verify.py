"""RE-010 #3928. Static #115 delegated-vote comparison from the repository root."""
import hashlib
import json
import mmap
import os
from pathlib import Path
import struct
import subprocess as sp
import sys
import tempfile

import capstone as cs

HERE = Path(__file__).resolve().parent
WORK = Path("work/i3928-pair-a").resolve()
NODE = Path("artifacts/node/115/hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CC = ["rustc", "+1.95.0", "--edition=2024"]
FLAGS = CC + ["--crate-type=cdylib", "--emit=obj", "-Copt-level=3", "-Coverflow-checks=yes",
              "-Ccodegen-units=4", "-Cllvm-args=-threads=1", "probe.rs", "--crate-name", "tiny4"]
TOTAL, SUM, TREE, SEARCH = 0x4221a90, 0x434f410, 0x37c3960, 0x4551930
VOTE, MEM, PANIC = 0x3c33f10, 0x64dfb50, 0x64df830
# FDE VA, length, Rust symbol fragment, (offset, ELF relocation type, referent)
SPEC = {
    TOTAL: (0xe8b9e8, 523, "delegated_wei", [(60, 9, MEM), (226, 4, SEARCH), (493, 4, SUM)]),
    SUM: (0xe9da28, 363, "11checked_sum", [(212, 4, TREE)]),
    TREE: (0x1213adc, 538, "9tree_step", [(511, 2, 0x646ebd8), (517, 9, PANIC),
                                         (526, 2, 0x646aa60), (532, 9, PANIC)]),
    SEARCH: (0xecfbe4, 455, "16binary_search_by", [(p, 9, MEM) for p in (68,224,266,365,408)]),
}


def check(ok, why):
    if not ok:
        raise ValueError(why)


def digest(b):
    return hashlib.sha256(b).hexdigest()


class Elf:
    """ELF64 little-endian. Resolve compiler section symbols as well as named definitions."""
    def __init__(self, b, kind):
        check(b[:6] == b'\x7fELF\x02\x01' and struct.unpack_from('<HH', b, 16) == (kind, 62), 'ELF')
        self.b = b
        sh = struct.unpack_from('<Q', b, 40)[0]
        size, count, index = struct.unpack_from('<HHH', b, 58)
        check(size == 64, 'section header')
        self.headers = [struct.unpack_from('<IIQQQQIIQQ', b, sh+i*size) for i in range(count)]
        table = self.data(index)
        self.names = [table[h[0]:].split(b'\0', 1)[0].decode() for h in self.headers]

    def data(self, key):
        i = self.names.index(key) if isinstance(key, str) else key
        _, _, _, _, off, length, *_ = self.headers[i]
        return self.b[off:off+length]

    def read(self, sec, va, n):
        _, _, _, base, off, length, *_ = self.headers[self.names.index(sec)]
        check(base <= va <= base+length-n, 'range '+sec)
        return self.b[off+va-base:off+va-base+n]

    def symbols(self, tab):
        strings = self.data(self.headers[self.names.index(tab)][6])
        for k, info, _, i, val, n in struct.iter_unpack('<IBBHQQ', self.data(tab)):
            name = strings[k:].split(b'\0', 1)[0].decode() if k else self.names[i]
            yield name, info & 15, i, val, n

    def relocs(self, sec):
        for p, info, add in struct.iter_unpack('<QQq', self.data('.rela'+sec)):
            name = self.syms[info >> 32][0]
            yield p, info & 0xffffffff, name, add


def build(root, reverse=False):
    source = (HERE/'probe.rs').read_text()
    if reverse:
        check(source.count('        rows.next()') == 1, 'mutation site')
        source = source.replace('        rows.next()', '        rows.next_back()')
    (root/'probe.rs').write_text(source)
    sp.run(FLAGS, cwd=root, check=True)
    objects = {}
    defs = {}
    for path in sorted(root.glob('*.o')):
        obj = Elf(path.read_bytes(), 1)
        objects[path.name] = digest(obj.b)
        obj.syms = list(obj.symbols('.symtab'))
        for sym, typ, i, val, n in obj.syms:
            if typ != 2 or not n:
                continue
            for va, (_, size, key, _) in SPEC.items():
                if key in sym:
                    check(va not in defs and val == 0 and n == len(obj.data(i)), 'extent '+sym)
                    defs[va] = obj, obj.names[i], sym, path.name
    check(defs.keys() == SPEC.keys(), 'definitions')
    return objects, defs


def frame(node, va, addr, n):
    header = node.read('.eh_frame', addr, 16)
    length, back, pc, span = struct.unpack('<IIii', header)
    cie = addr+4-back
    c = node.read('.eh_frame', cie, 26)
    check((cie, c[9:12], c[16]) == (0xca6ed8, b'zR\0', 27) or
          (cie, c[9:14], c[24]) == (0x103d604, b'zPLR\0', 27), 'CIE encoding')
    check(addr+8+pc == va and span == n, 'FDE')
    body = node.read('.text', va, n)
    ins = list(cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64).disasm(body, va))
    starts = {i.address for i in ins}
    check(sum(i.size for i in ins) == n, 'decode')
    for i in ins:
        if i.mnemonic.startswith('j'):
            check(int(i.op_str, 16) in starts, 'branch')
    return body, ins, dict(va=hex(va), end=hex(va+n), fde=hex(addr), cie=hex(cie),
                           fde_bytes=node.read('.eh_frame', addr, length+4).hex())


def place(raw, va, plan, target):
    check(len(raw) == len(target), 'length')
    b = bytearray(raw)
    for p, kind, dest in plan:
        check(b[p:p+4] == bytes(4) and kind in (2,4,9), 'relocation field')
        struct.pack_into('<i', b, p, dest-(va+p+4))
    check(b == target, 'placed bytes')


def reject(*args):
    try:
        place(*args)
    except ValueError:
        return
    raise ValueError('accepted corruption')


def compare(node, defs):
    slots = {MEM, PANIC, 0x64e7980, 0x646ebd8, 0x646aa60}
    dyn = {p: (info & 0xffffffff, info >> 32, a)
           for p, info, a in struct.iter_unpack('<QQq', node.data('.rela.dyn')) if p in slots}
    check(dyn[MEM] == (6,12,0) and list(node.symbols('.dynsym'))[12][0] == 'memcmp', 'memcmp')
    check(dyn[0x64e7980] == (8,0,TOTAL) and dyn[PANIC] == (8,0,0x1680c10), 'GOT targets')
    _, ins, vote = frame(node, VOTE, 0x1243f94, 2462)
    call, = [i for i in ins if i.address == 0x3c341ef]
    check(call.bytes[:2] == b'\xff\x15' and call.address+6+struct.unpack('<i',call.bytes[2:])[0]
          == 0x64e7980, 'vote call')
    vote.update(site=hex(call.address), instruction=call.bytes.hex(), slot='0x64e7980')
    records = []
    lines = []
    for va, (addr, n, key, plan) in SPEC.items():
        obj, sec, sym, name = defs[va]
        raw = obj.data(sec)
        check(len(raw) == n, "STT_FUNC/FDE length")
        target, ins, rec = frame(node, va, addr, n)
        lines.extend(f'{i.address:x} {i.bytes.hex():30} {i.mnemonic} {i.op_str}'.rstrip() for i in ins)
        rels = list(obj.relocs(sec))
        check([(p,k,a) for p,k,s,a in rels] == [(p,k,-4) for p,k,d in plan], 'RELA')
        edges = []
        for j, ((p,k,s,a), (_,_,dest)) in enumerate(zip(rels, plan)):
            site, = [i for i in ins if i.address+i.size == va+p+4]
            edge = dict(site=hex(site.address), offset=p, type=k, symbol=s, addend=a, dest=hex(dest),
                        operand=target[p:p+4].hex())
            if k == 4:
                callee, section, symbol, _ = defs[dest]
                check(site.bytes[0] == 0xe8 and (s == symbol or (s == section and obj is callee)), 'callee')
            elif k == 9:
                check(s == 'memcmp' if dest == MEM else s.endswith('6option13unwrap_failed'), 'GOT symbol')
            else:
                check(site.mnemonic == 'lea' and dyn[dest] == (8,0,0x43a956), 'Location')
                loc = obj.data(s)
                check(list(obj.relocs(s)) == [(0,1,'.rodata.str1.1',0)], 'filename relocation')
                check(loc == node.read('.data.rel.ro',dest,24), 'Location bytes')
                _, length, line, col = struct.unpack('<QQII',loc)
                filename = node.read('.rodata',0x43a956,length)
                check(length == 95 and obj.data('.rodata.str1.1')[:length] == filename, 'filename')
                edge.update(location=loc.hex(), filename=filename.decode(), line=line, column=col)
            edges.append(edge)
            bad = plan.copy()
            bad[j] = (p,k,dest+1)
            reject(raw,va,bad,target)
        place(raw,va,plan,target)
        masked = {i for p,_,_ in plan for i in range(p,p+4)}
        for i in set(range(n))-masked:
            bad = bytearray(raw)
            bad[i] ^= 1
            reject(bad,va,plan,target)
        reject(raw[:-1],va,plan,target)
        rec.update(symbol=sym, object=name, source=raw.hex(), target=target.hex(), length=n,
                   raw_equal=sum(x==y for x,y in zip(raw,target)), placed_equal=n,
                   relocations=edges, rejected_changes=n-len(masked), rejected_redirects=len(plan))
        records.append(rec)
    return dict(vote=vote, dynamic={hex(k):v for k,v in dyn.items()}, bodies=records), '\n'.join(lines)+'\n'


def main():
    check(sys.argv[1:] in ([], ['--write']), 'usage: verify.py [--write]')
    WORK.mkdir(parents=True, exist_ok=True)
    os.environ['TMPDIR'] = str(WORK)
    with NODE.open('rb') as f, mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ) as data:
        check(digest(data) == SHA, 'node')
        node = Elf(data,3)
        print(HERE.name, SHA, flush=True)
        for i in range(2):
            with tempfile.TemporaryDirectory(dir=WORK) as tmp:
                root = Path(tmp)
                hashes, defs = build(root)
                result = (hashes, *compare(node, defs))
                if i == 0:
                    first = result
                    sp.run(CC+['--test','-O','-Coverflow-checks=yes','-Ccodegen-units=1','probe.rs','-o','unit'],
                           cwd=root,check=True)
                    sp.run(['./unit','--test-threads=1'],cwd=root,check=True)
                else:
                    check(result == first, 'repeat')
        _, records, asm = result
        with tempfile.TemporaryDirectory(dir=WORK) as tmp:
            _, mutated = build(Path(tmp), reverse=True)
            obj, sec, sym, _ = mutated[TREE]
            raw = obj.data(sec)
            before = node.read('.text', TREE, SPEC[TREE][1])
            reject(raw, TREE, SPEC[TREE][3], before)
            records['next_back_control'] = dict(symbol=sym, length=len(raw), source=raw.hex(),
                                                relocations=list(obj.relocs(sec)))
            print('rejected next_back tree step', len(raw), 'vs', len(before))
        records.update(target=SHA, objects=hashes, rustc=sp.check_output(CC+['-Vv'],text=True),
                       command=FLAGS, probe=digest((HERE/'probe.rs').read_bytes()), capstone=cs.__version__)
        for name, text in [('records.json', json.dumps(records,indent=2, sort_keys=True)+'\n'), ('target.txt', asm)]:
            if '--write' in sys.argv:
                (HERE/name).write_text(text)
            check((HERE/name).read_text() == text, name)
        for r in records['bodies']:
            print(r['va'], 'raw', r['raw_equal'], '/',r['length'], 'placed', r['placed_equal'],
                  'rejected byte changes',r['rejected_changes'],'redirects',r['rejected_redirects'])
        print('PASS two identical builds, 4 complete FDEs, four truncated bodies rejected')


if __name__ == '__main__':
    main()
