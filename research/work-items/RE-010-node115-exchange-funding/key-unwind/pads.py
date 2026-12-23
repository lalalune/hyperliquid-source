"""Map linked #115 cleanup actions via the EH header and actual FDE."""
from hashlib import sha256
from pathlib import Path
import sys
from struct import unpack_from

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'key-vector'))
from vector import img, x, slots, prepare, base, buf, malloc, fragment, STACK

outer, inline, vector, sort = 0x5346dd0, 0x22c06b0, 0x5b89b80, 0x4f3a3e0


def data(a, size):
    i = img.offset(a)
    return img.blob[i:i+size]


def word(a):
    return unpack_from('<i', data(a, 4))[0]


def metadata(a, verbose=False):
    _, end = img.exact_fde(a)
    hdr = img.named['.eh_frame_hdr']['address']
    assert data(hdr, 4) == bytes.fromhex('011b033b')
    lo, hi = 0, word(hdr+8)
    while lo < hi:
        mid = (lo+hi)//2
        if hdr+word(hdr+12+8*mid) < a:
            lo = mid+1
        else:
            hi = mid
    row = hdr+12+8*lo
    assert hdr+word(row) == a
    f = hdr+word(row+4)
    cie = f+4-word(f+4)
    assert data(cie+9, 5) == b'zPLR\0' and data(cie+23, 2) == b'\x1b\x1b'
    assert f+8+word(f+8) == a and word(f+12) == end-a and data(f+16, 1) == b'\4'
    lsda = f+17+word(f+17)
    assert data(lsda, 3) == b'\xff\xff\1'
    size = data(lsda+3, 1)[0]
    assert size < 128
    table = data(lsda, 4+size)
    frame = data(f, word(f)+4)
    if verbose:
        print('FDE', hex(a), hex(end), sha256(data(a, end-a)).hexdigest())
        for va, raw in [(row,data(row,8)), (cie,data(cie,word(cie)+4)), (f,frame), (lsda,table)]:
            print(hex(va), raw.hex())
    return frame, table


def ranges(a):
    _, table = metadata(a, True)
    it = iter(table[4:])
    def leb():
        n = 0
        for shift in range(0, 64, 7):
            b = next(it)
            n |= (b & 127) << shift
            if b < 128:
                return n
        raise ValueError
    result = {}
    while it.__length_hint__():
        lo = a+leb()
        hi = lo+leb()
        offset = leb()
        assert leb() == 0 and a <= lo < hi <= img.exact_fde(a)[1]
        pad = a+offset if offset else 0
        result[lo,hi] = pad
        print('range', hex(lo), hex(hi), hex(pad))
        if pad:
            print('tail', data(pad,img.exact_fde(a)[1]-pad).hex())
    return result


if __name__ == '__main__':
    print('RE-010 #3919 node #115', sha256(img.blob).hexdigest())
    tables = {a:ranges(a) for a in (outer,inline,vector,sort)}

    resume = 0x63f0a50
    release = slots[0x64df4a0]
    scratch = base+0x14000
    token = 0x123456789abcdef
    assert release == 0x635de30 and slots[0x64e4e30] == sort
    assert data(resume, 2) == b'\xff\x25'
    print('resume', hex(resume), data(resume, 16).hex())
    for a, sites in [(outer,[0x5346e12,0x5346e51,0x5346e9b,0x5346ead]),
                     (inline,[0x22c06fa,0x22c07c6,0x22c07f2,0x22c0844,0x22c0885,0x22c08a7]),
                     (vector,[0x5b89b9b,0x5b89c42,0x5b89c6b]), (sort,[0x4f3a488])]:
        for site in sites:
            print('site', hex(site), data(site, 6).hex())

    def pad(a, pc):
        dest, = [v for (l,h),v in tables[a].items() if l <= pc < h]
        return dest

    def trial(entry, n, interrupt, change=None):
        c, keep = prepare(list(range(n)), n//2, 0, change)
        m, r = c.memory, c.regs
        sibling = entry == inline
        owner = inline if sibling else vector
        reserve = 0x22c07f2 if sibling else 0x5b89c6b
        predicate = 0x22c07c6 if sibling else 0x5b89c42
        call = 0x22c08a7 if sibling else 0x5346ead
        frees = []
        def allocate(cpu):
            r[x.RAX] = buf if r[x.RDI] == 32 else scratch
        def drop(cpu):
            frees.append((r[x.RDI],r[x.RSI],r[x.RDX]))
        c.slots.update({malloc:allocate,release:drop})
        c.calls[0x231e050] = c.calls[0x5963a10]
        c.real.update([vector,0x294c650,sort,resume])
        for slot in (0x64df4a0,0x64e4e30):
            m.statics[slot] = slots[slot]

        def unwind(a, pc):
            landing = pad(a, pc)
            assert landing
            r[x.RAX] = token
            fragment(c, landing, (resume,), 25)
            assert r[x.RDI] == token

        site = {'reserve':reserve,'predicate':predicate,'sort':call}[interrupt]
        fragment(c, entry, (site,), 100000)
        if site == call:
            assert (r[x.RDI],r[x.RSI]) == (buf,len(keep))
            saved = r.copy()
            fragment(c, call, (0x4f3a488,), 100)
            assert r[x.RCX] == max(n,512)
            unwind(sort,0x4f3a488)
            # Model caller context recovery at the protected call.
            r[:] = saved
            unwind(entry,call)
        else:
            unwind(owner,site)
        return frees

    count = 0
    for entry in (outer,inline):
        for kind, lengths in [('predicate',[4]),('reserve',[5]),('sort',[63,512,513,514])]:
            for n in lengths:
                expected = [(scratch,8*n,0)] if n>512 else []
                expected.append((buf,8*(1<<(n-1).bit_length()) if kind=='sort' else 32,0))
                got = trial(entry,n,kind)
                print(hex(entry),kind,n,got)
                assert got == expected
                count += 1
    print('paths', count)
    for entry, n, kind, field, old, new in [
            (outer,513,'sort',0x4f3a4cd,1,2),
            (inline,514,'sort',0x4f3a4de,3,2),
            (outer,512,'sort',0x5346ec8,3,2),
            (inline,63,'sort',0x22c08d1,3,2),
            (outer,5,'reserve',0x5b89cdc,3,2),
            (inline,4,'predicate',0x22c08d1,3,2)]:
        assert data(field,1) == bytes([old])
        mutant = trial(entry,n,kind,{field:new})
        assert mutant != trial(entry,n,kind)
        print('detected',hex(field),old,new,mutant)
