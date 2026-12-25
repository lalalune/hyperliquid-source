"""Follow RPC error ownership into both levels of backtrace destruction."""
from pathlib import Path
from struct import pack
import runpy

g = runpy.run_path(str(Path(__file__).resolve().parents[1]/'rpc-error-dispatch/check.py'))
node = g['node']
lazy = g['lazy']
frame = 0x477c5f0
free = 0x64df4a0
slots = {free: (0x635de30, '_rjem_sdallocx'),
         0x64df6b8: (0x1680e80, '9panic_fmt'),
         0x64df4c0: (0x1680cab, '16panic_in_cleanup')}
edges = {78:frame, 126:frame, 168:free, 190:0x7e189e, 197:0x6496ca8,
         208:0x64df6b8, 238:frame, 249:0x64df4c0, 270:frame,
         298:free, 306:0x63f0a50, 312:0x64df4c0}


def check(src, starts):
    root = src.dest(starts[0]+18)
    child = src.dest(root+78)
    # ErrorImpl Drop is the first slot of the boxed Error vtable.
    box = src.rel[src.dest(starts[2]+6)][0]
    for im, drop, dest in [(src,box,root),(node,0x47752b0,lazy)]:
        assert im.body(drop)[10] == 0xe9 and im.dest(drop+11) == dest
        print('boxed',hex(drop),im.body(drop).hex(),hex(dest))
    assert node.rel[node.dest(0x4775a40+6)][0] == 0x47752b0
    assert 'LazyLock' in src.fields[box+11][1]
    for off in (78,126,238,270):
        assert src.dest(root+off) == child and 'BacktraceFrame' in src.fields[root+off][1]
    assert src.fields[root+306] == (4,'_Unwind_Resume')
    mapping = {}
    code = []
    for a,b,fix in [(root,lazy,edges),(child,frame,{32:free,172:free})]:
        for off,to in fix.items():
            u = src.dest(a+off)
            assert mapping.setdefault(to,u) == u and node.dest(b+off) == to
            if to in slots:
                kind,name = src.fields[a+off]
                assert kind == 9 and slots[to][1] in name
        code.append(g['compare'](src,a,b,fix))
    msg = b'internal error: entered unreachable code: invalid Once state'
    loc = mapping[0x6496ca8]
    for im,m,l in [(src,mapping[0x7e189e],loc),(node,0x7e189e,0x6496ca8)]:
        record = im.read(l,24,'.data.rel.ro')
        assert record == pack('<QQII',0,86,91,18)
        path = im.read(im.rel[l][0],86,'.rodata')
        assert path.endswith(b'/library/std/src/sys/sync/once/futex.rs')
        assert im.read(m,len(msg),'.rodata') == msg
        print('panic',hex(m),msg.hex(),hex(l),record.hex(),hex(im.rel[l][0]),path)
    assert src.read(src.rel[loc][0],86,'.rodata') == path
    raw = 0
    for y,v in [(k,p[0]) for k,p in slots.items()] + [(0x6496ca8,0x442e47)]:
        x = mapping[y]
        _,va,actual = node.rel[y]
        old = src.rel[x][2]
        assert old == pack('<QQq',x,8,src.rel[x][0])
        assert actual == pack('<QQq',y,8,v) != pack('<QQq',y,8,v+1)
        raw += sum(i == j for i,j in zip(old,actual))
        print('RELATIVE',hex(va),old.hex(),actual.hex())
    print('code raw/placed',list(map(sum,zip(*code))),'data raw',len(msg)+24+86,
          'RELA raw/placed',raw,96)
    return src.body(root),src.body(child)


assert check(g['first'],g['starts']) == check(g['second'],g['other'])
