"""Compare the four linked finish_grow destinations. Static ELF reads only."""
import json
import sys
from hashlib import sha256
from pathlib import Path
from struct import pack_into, unpack_from

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'i17906-writer-growth'))
from growth import Image, SHA, compare

LINK = HERE.parents[1] / 'RE-002-node115-jemalloc-source-link'
report = (LINK / 'linked-comparison.json').read_bytes()
if not (sha256(report).hexdigest() == '9ddce9dd765b12be5022ce8f018349e0a49fc6a9a907956143dac467c640fbf0'):
    raise AssertionError()
meta = json.loads(report)
if not (meta['target_sha256'] == SHA):
    raise AssertionError()
records = {r['start']: r for r in meta['records']}
symbols = ['_rjem_rallocx', '_rjem_realloc', '_rjem_mallocx', '_rjem_malloc']


def body(im, va, name):
    fde = im.index[va]
    delta, size = unpack_from('<iI', im.get('.eh_frame', fde, 16), 8)
    if not (fde + 8 + delta == va):
        raise AssertionError()
    data = im.get('.text', va, size)
    digest = sha256(data).hexdigest()
    print(name, hex(va), hex(fde), size, digest)
    if im.node:
        r = records[va]
        if not (r['fde'] == fde and r['end'] == va + size and r['sha256'] == digest):
            raise AssertionError()
        if not (r['builds'][0]['symbol'] == name):
            raise AssertionError()
    else:
        if not (im.symbols[va].name == name and im.symbols[va]['st_size'] == size):
            raise AssertionError()
    return data


def trace(im):
    rows, _ = im.trace()
    grow, fields = rows[-1]
    va = 0x43bd550 if im.node else next(k for k,s in im.symbols.items()
                                       if 'finish_grow' in s.name and s['st_size'] == len(grow)
                                       and im.get('.text', k, len(grow)) == grow)
    if not (im.get('.text', va, len(grow)) == grow):
        raise AssertionError()
    calls = [im.resolve(va+k+4+unpack_from('<i',grow,k)[0]) for k in fields]
    return rows, [(k,body(im,k,n)) for k,n in zip(calls,symbols,strict=True)]


def source(build, left):
    from elftools.elf.elffile import ELFFile
    path, = Path('work/i17906',build).glob('x*/release/build/tikv*/out/build/src/jemalloc.pic.o')
    with path.open('rb') as f:
        elf = ELFFile(f)
        for va, _ in left:
            r = records[va]
            spec = r['builds'][0]
            section = '.text.' + spec['symbol']
            data = elf.get_section_by_name(section).data()
            h = sha256(data).hexdigest()
            if not (h == r['unlinked_sha256']):
                raise AssertionError()
            rel = elf.get_section_by_name('.rela' + section)
            syms = elf.get_section(rel['sh_link'])
            for x, (k,kind,name,_,add) in zip(sorted(rel.iter_relocations(),key=lambda r: r['r_offset']),spec['fields'],strict=True):
                sym = syms.get_symbol(x['r_info_sym'])
                actual = sym.name or elf.get_section(sym['st_shndx']).name
                if not ((x['r_offset'],x['r_info_type'],actual,x['r_addend']) == (k,kind,name,add)):
                    raise AssertionError()
            print('object',section,h,rel.num_relocations())


def check(left, right):
    total = raw = masked = 0
    for (va,a),(pc,b) in zip(left,right,strict=True):
        if not (len(a) == len(b)):
            raise AssertionError()
        fields = records[va]['builds'][0]['fields']
        offsets = set()
        for k,kind,name,dest,add in fields:
            if not (kind in (2,4,22,42)):
                raise AssertionError()
            if not (unpack_from('<i',a,k)[0] == (dest if kind == 22 else dest+add-va-k)):
                raise AssertionError()
            offsets.update(range(k,k+4))
        if not (len(offsets) == 4*len(fields)):
            raise AssertionError()
        diff = [k for k in range(len(a)) if a[k] != b[k]]
        outside = set(diff)-offsets
        print(hex(va), 'raw',len(a)-len(diff),'size',len(a),'fields',len(fields),
              'diff',diff,'outside',sorted(outside))
        if not (not outside):
            raise AssertionError('code')
        total += len(a)
        raw += len(a)-len(diff)
        masked += len(offsets)
    print('total',total,'raw',raw,'unmasked',total-masked)


def destination(im, addr):
    if im.node and addr == 0x6349510:
        return 'sz_size2index_compute.part.0'
    if im.node and addr in records:
        return records[addr]['builds'][0]['symbol'].removeprefix('unlikely.')
    if addr in im.symbols:
        return im.symbols[addr].name
    stub = im.get('.plt',addr,6)
    if not (stub[:2] == b'\xff\x25'):
        raise AssertionError()
    got = addr+6+unpack_from('<i',stub,2)[0]
    rel, = (r for r in im.elf.get_section_by_name('.rela.plt').iter_relocations()
            if r['r_offset'] == got and r['r_info_type'] == 7)
    return im.elf.get_section_by_name('.dynsym').get_symbol(rel['r_info_sym']).name


def edges(im, left, right):
    count = 0
    for (va,_),(pc,b) in zip(left,right,strict=True):
        for k,kind,name,dest,add in records[va]['builds'][0]['fields']:
            if kind != 4 and not name.startswith('.text.'):
                continue
            if not (add == -4 and b[k-1] in (0xe8,0xe9)):
                raise AssertionError()
            addr = pc+k+4+unpack_from('<i',b,k)[0]
            symbol = destination(im,addr)
            if not (symbol == name.removeprefix('.text.')):
                raise AssertionError('callee')
            if im.node:
                if not (addr == dest):
                    raise AssertionError()
            print('edge',hex(pc+k-1),hex(addr),symbol)
            count += 1
    print('resolved',count)


def main():
    node = Image('node')
    ref, left = trace(node)
    edges(node,left,left)
    base, old = trace(Image('a'))
    compare(ref,base)
    print('default sizes', [len(b) for _,b in old])
    if not (sum(len(a)==len(b) for (_,a),(_,b) in zip(left,old)) == 1):
        raise AssertionError()
    for name in ('sp1','sp2'):
        source(name,left)
        im = Image(name)
        rows, right = trace(im)
        compare(ref,rows)
        check(left,right)
        edges(im,left,right)
        helper = next(k for k,s in im.symbols.items() if s.name == 'sz_size2index_compute.part.0')
        if not (im.symbols[helper]['st_size'] == 66):
            raise AssertionError()
        for image,pc in [(node,0x6349510),(im,helper)]:
            fde = image.index[pc]
            d,n = unpack_from('<iI', image.get('.eh_frame',fde,16),8)
            if not (fde+8+d == pc and n == 66):
                raise AssertionError()
        if not (im.get('.text',helper,66) == node.get('.text',0x6349510,66)):
            raise AssertionError()
        print('size helper',hex(helper),node.get('.text',0x6349510,66).hex())
    pc, wrapper = right[0]
    bad = bytearray(wrapper)
    pack_into('<i',bad,7,right[-1][0]-pc-11)
    check(left[:1],[(pc,bad)])
    try:
        edges(im,left[:1],[(pc,bad)])
    except AssertionError as e:
        if not (str(e) == 'callee'):
            raise AssertionError()
        print('rejected tail redirected to malloc')
    else:
        raise RuntimeError('missed redirect')
    for n, (va,b) in enumerate(right):
        bad = bytearray(b)
        bad[4] ^= 1
        try:
            check([left[n]],[(va,bad)])
        except AssertionError as e:
            if not (str(e) == 'code'):
                raise AssertionError()
            print('rejected',symbols[n],4)
        else:
            raise RuntimeError('missed code change')


if __name__ == '__main__':
    if not __debug__:
        sys.exit('assertions required')
    main()
