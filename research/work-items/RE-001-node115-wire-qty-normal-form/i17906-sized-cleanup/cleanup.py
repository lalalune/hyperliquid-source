"""Bind WireQty landing pad through the sized free tail and shared storage."""
import sys
from pathlib import Path
from hashlib import sha256
from struct import unpack_from

sys.path.insert(0,str(Path(__file__).resolve().parent.parent / 'i17906-allocator-dispatch'))
from dispatch import Image, trace, body, check, edges, source


def disp(b, k):
    return unpack_from('<i',b,k)[0]


def tables(pc,b,offset):
    i = offset
    return (pc+i+4+disp(b,i), disp(b,i+11), pc+i+26+disp(b,i+22))


def shared(im, alloc, release):
    a = tables(*alloc,20)
    b = tables(*release,36)
    print('storage',*[hex(x) for x in a+b])
    assert a == b, 'storage split'
    section = im.elf.get_section_by_name('.bss')
    assert section['sh_type'] == 'SHT_NOBITS'
    assert section['sh_addr'] <= a[0] and a[0]+513 <= a[2]
    assert a[2]+1856 <= section['sh_addr']+section['sh_size']
    tls, = (s for s in im.elf.iter_segments() if s['p_type']=='PT_TLS')
    assert tls['p_memsz'] % tls['p_align'] == 0
    start = tls['p_memsz'] + a[1]
    assert start >= 0 and start+2632 == tls['p_filesz']
    data = tls.data()[start:]
    print('tls',hex(tls['p_vaddr']+start),start,len(data),sha256(data).hexdigest())
    if not im.node:
        syms = {s.name:s for s in im.elf.get_section_by_name('.symtab').iter_symbols()}

        for k,n,size in [(0,'sz_size2index_tab',513),(1,'tsd_tls',2632),(2,'sz_index2size_tab',1856)]:
            s = syms['_rjem_je_'+n]
            assert s['st_size'] == size
            assert s['st_value'] == a[k]+(tls['p_memsz'] if k==1 else 0)
    return data


def route(im):
    rows, targets = trace(im)
    va = 0x41c57f0 if im.node else next(k for k,s in im.symbols.items()
                                       if 'wire_qty_to_string' in s.name)
    pc = va+0x371
    pad = im.get('.text',pc,26)
    print('pad',hex(pc),pad.hex())
    assert pad[:22].hex() == '4889c3488b7424084885f6740d488b7c241031d2ff15'
    free = im.resolve(pc+26+disp(pad,22))
    fast = body(im,free,'_rjem_sdallocx')
    print('fast',fast.hex())
    assert len(fast) == 165 and fast[160] == 0xe9
    slow = free+165+disp(fast,161)
    default = body(im,slow,'_rjem_je_sdallocx_default')
    print('malloc',targets[-1][1].hex())
    init = shared(im,targets[-1],(free,fast))
    return init,targets[-1],[(free,fast),(slow,default)]


def main():
    node = Image('node')
    ref,_,left = route(node)
    edges(node,left,left)
    for build in ['sp1','sp2']:
        im = Image(build)
        init,alloc,right = route(im)
        assert init == ref and len(init)==2632
        source(build,left)
        check(left,right)
        edges(im,left,right)
    pc,fast = right[0]
    for k in (36,47,58):
        bad = bytearray(fast)
        bad[k] ^= 1
        check(left[:1],[(pc,bad)])
        try:
            shared(im,alloc,(pc,bad))
        except AssertionError as e:
            assert str(e) == 'storage split'
            print('rejected split',k)
        else:
            raise RuntimeError(k)
    bad = bytearray(fast)
    bad[31] ^= 1
    try:
        check(left[:1],[(pc,bad)])
    except AssertionError as e:
        assert str(e) == 'code'
        print('rejected page branch')
    else:
        raise RuntimeError('page branch')


if __name__ == '__main__':
    if not __debug__:
        sys.exit('assertions required')
    main()
