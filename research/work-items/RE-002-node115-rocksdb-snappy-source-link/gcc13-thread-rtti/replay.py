"""Bind the version_builder thread vtable to GCC RTTI, methods and unwind records."""
from pathlib import Path
import runpy
import struct
import tempfile
from hashlib import sha256

here = Path(__file__).resolve().parent
base = runpy.run_path(str(here.parent/'gcc13-options-cleanup/replay.py'))
run, check, word, extract, rel = (base[k] for k in ('run', 'check', 'word', 'extract', 'relocations'))
node, target, records, frames = (base[k] for k in ('node', 'target', 'records', 'frames'))
print('thread probe', sha256((here/'probe.cc').read_bytes()).hexdigest())
vt, ti, name = 0x64cccb8, 0x64ccc50, 0x971020
methods = [0x5f44f00, 0x5f451c0, 0x5f44f40]
dtor = records[methods[0]]['builds'][0]['symbol']
state = dtor[2:-4]+'E'
vtable, info, ts = ('_ZT'+k+state for k in 'VIS')
symbols = [dtor, dtor[:-4]+'D0Ev', dtor[:-4]+'6_M_runEv']
slots = [dtor[:-4]+'D1Ev', *symbols[1:]]
addresses = dict(zip([info, ts, *slots], [ti, name, *methods]))
plt = {'_ZdlPvm': 0x63f0d80, '_ZNSt6thread6_StateD2Ev': 0x63f12a0,
       '_ZSt25__throw_bad_function_callv': 0x63f0f10}
dyn = run('readelf', '-Wr', target).splitlines()


def bind_data(obj):
    imports = {'_ZTVN10__cxxabiv120__si_class_type_infoE': 'CXXABI_1.3',
               '_ZTINSt6thread6_StateE': 'GLIBCXX_3.4.22'}
    indices = {}
    for line in run('readelf', '--dyn-syms', '-W', target).splitlines():
        for sym, ver in imports.items():
            if sym+'@'+ver in line.split():
                print(line)
                indices[sym] = int(line.split()[0][:-1])
    # Parse the target RELA interval in file order, including addends.
    found = {}
    for off in range(0x6be8, 0x16a8b0, 24):
        addr = struct.unpack_from('<Q', node, off)[0]
        if ti <= addr < ti+24 or vt <= addr < vt+40:
            assert addr not in found
            found[addr] = off
    assert len(found) == 7
    for start, sym, size in [(vt, vtable, 40), (ti, info, 24)]:
        section = '.data.rel.ro.'+sym
        raw = extract(obj, section)
        assert len(raw) == size
        check(sym, start, raw, 8192, [0, 8])
        for pos, kind, ref, add in rel(obj, section):
            assert kind == 'R_X86_64_64'
            if ref in indices:
                tag = indices[ref]*2**32+1
            else:
                tag = 8
                add += addresses[ref]
            loc = start+pos
            check(ref, found.pop(loc), struct.pack('<QQq', loc, tag, add), 0, [0, 8, 16])
    assert not found
    raw = extract(obj, '.rodata.'+ts)
    assert node.count(raw) == 1 and raw == state.encode()+b'\0'
    check('name', name, raw, 0, [1, len(raw)-1])


def compare(tmp):
    for tool in ('g++', 'readelf', 'objcopy'):
        print(run(tool, '--version').splitlines()[0])
    obj = tmp/'thread.o'
    saved = {}
    for flags in [['-fno-rtti'], []]:
        run('g++', '-std=c++17', '-O3', '-fPIC', '-ffunction-sections', *flags,
            '-c', here/'probe.cc', '-o', obj)
        print(flags, sha256(obj.read_bytes()).hexdigest())
        entries = rel(obj, '.data.rel.ro.'+vtable)
        print(entries)
        assert [x[2] for x in entries] == (slots if flags else [info, *slots])
        if flags:
            assert info not in run('readelf', '-SW', obj) and ts not in run('readelf', '-SW', obj)
        for sym in symbols:
            sec = '.text.'+sym
            pair = (extract(obj, sec), rel(obj, sec))
            assert saved.setdefault(sym, pair) == pair
    aliases = [line.split() for line in run('readelf', '-Ws', obj).splitlines()
               if line.split() and line.split()[-1] in (dtor, slots[0])]
    print('D1/D2', aliases)
    assert len(aliases) == 2 and aliases[0][1:7] == aliases[1][1:7]
    bind_data(obj)
    for sym, dest in plt.items():
        line, = [l for l in dyn if 'JUMP_SLOT' in l and sym+'@' in l]
        print(line)
        slot = int(line.split()[0], 16)
        check('PLT', dest, b'\xff\x25'+struct.pack('<i', slot-dest-6), 4096, [2])
    eh = extract(obj, '.eh_frame')
    offsets = {s: p for p, k, s, a in rel(obj, '.eh_frame') if k == 'R_X86_64_PC32' and a == 0}
    for va, sym in zip(methods, symbols):
        code, patches = saved[sym]
        print(sym, code.hex(), patches)
        for pos, kind, ref, add in patches:
            if ref == vtable:
                assert kind == 'R_X86_64_REX_GOTPCRELX' and code[pos-2] == 0x8b
                code[pos-2] = 0x8d
                dest = vt
            else:
                assert kind == 'R_X86_64_PLT32'
                dest = plt[ref]
            word(code, pos, dest+add-va-pos)
        check('text', va, code, 4096, [p[0] for p in patches])
        row = frames[va]
        assert int(row[1], 16) == va+len(code) and int(row[2]) == len(code)
        f, cie = map(lambda x: int(x, 16), row[4:6])
        pc = offsets['.text.'+sym]-8
        length = struct.unpack_from('<I', eh, pc)[0]+4
        frame = eh[pc:pc+length]
        word(frame, 4, f+4-cie)
        word(frame, 8, va-f-8)
        if len(row) == 8:
            table = '.gcc_except_table.'+sym
            lsda = int(row[6], 16)
            assert offsets[table] == pc+17
            word(frame, 17, lsda-f-17)
            check('LSDA', lsda, extract(obj, table), 0, [3])
        check('FDE', f, frame, 0, [4, 8, 12, length-3])
    caller = records[0x5f49170]
    print(caller['builds'][0]['symbol'])
    field, = [x for x in caller['builds'][0]['fields'] if x[2] == vtable]
    assert field == [848, 42, vtable, vt, -4]
    off = caller['start']-4096
    body = node[off:caller['end']-4096]
    assert sha256(body).hexdigest() == caller['sha256']
    print('LoadTableHandlers', hex(caller['start']+845), body[845:879].hex())
    assert caller['start']+852+struct.unpack_from('<i', body, 848)[0] == vt
    print('methods=3 text=151 FDE=84 LSDA=8 RELA=168 name=71 vtable=40 typeinfo=24')


with tempfile.TemporaryDirectory(dir='work') as tmp:
    compare(Path(tmp))
