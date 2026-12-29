"""RE-012 static placement from saved ThinLTO objects and pinned external bindings."""
import json
import struct
import sys
from pathlib import Path

import capstone

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent/'reconnect-drop-placement'),
                str(HERE.parents[1]/'RE-012-node115-tcp-client')]
import place
import check

PC, BASE = 0x5ab3b90, 0x939fe8


def group(directory, crate='tcp_client'):
    release = Path(directory)/'release'
    deps = release/'deps'
    root, = (p.name for p in deps.glob('tcp_client-????????????????')
             if p.samefile(release/'tcp-client'))
    prefix = root + '.' + crate + ('.' if crate == 'tcp_client' else '-')
    return [check.Object(p) for p in sorted(deps.glob(prefix + '*.o'))]


def placement(im, item, pc):
    obj, name, section, code = item
    src, row = place.inputs('tcp-client', pc)
    assert src == code and im.exact_fde(pc) == (pc, pc+len(src))
    fields = []
    for (off, kind, add, sym), old, b in zip(
            obj.rela(section), row['relocations'], row['bindings'], strict=True):
        assert old == dict(offset=off, kind=kind, addend=add)
        assert off == b['offset'] and code[off:off+4] == bytes(4)
        assert check.stable(sym[0]) == b['object_symbol']
        addr = b['operand']
        if 'switch_bytes' in b:
            assert kind == 2 and addr == BASE + add + 4 and sym[2] == 0
            fields.append((off, BASE+add))
            continue
        assert add == -4
        if kind == 2:
            if 'constant_hex' in b:
                literal = bytes.fromhex(b['constant_hex'])
                assert im.read(addr, len(literal)) == literal
            else:
                path, line, col = im.location(addr, im.relative())
                assert ['/'.join(path.split('/')[-3:]), line, col] == b['target_location']
        else:
            assert kind in (4, 9)
            dest = addr if kind == 4 else im.relative().get(addr, im.imports.get(addr))
            assert dest == b['target']
            if isinstance(dest, str):
                assert dest == sym[0]
            elif dest != 0x63f0a50:
                assert list(im.exact_fde(dest)) == b['target_extent']
        fields.append((off, addr+add))
    return src, row, fields


def dispatch(item, linked, actual):
    obj, _, text, _ = item
    tables = [(a+4, s[1]) for _, _, a, s in obj.rela(text) if s[1].startswith('.rodata._ZN')]
    starts = [p for p, _ in tables]
    assert starts == [0, 16, 36, 52]
    section, = {s for _, s in tables}
    raw = obj.data[section]
    assert raw == bytes(68)
    entries = list(obj.rela(section))
    assert [r[0] for r in entries] == list(range(0, len(raw), 4))
    insns = {i.address: i for i in capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
             .disasm(linked, PC)}
    assert sum(i.size for i in insns.values()) == len(linked)
    data = bytearray(raw)
    rows = []
    for off, kind, add, (_, section, value, _, _) in entries:
        assert kind == 2 and section == text
        start = max(t for t in starts if t <= off)
        delta = PC + value + add - (BASE+off)
        struct.pack_into('<i', data, off, delta)
        dest = BASE + start + delta
        assert dest in insns
        rows.append(dict(offset=off, addend=add, symbol_value=value, table=BASE+start,
                         state=(off-start)//4, dest=dest))
    assert data == actual and rows[8]['dest'] == 0x5ab3cea
    for r in rows:
        bad = data.copy()
        bad[r['offset']] ^= 1
        assert bad != actual
    wrong = data.copy()
    wrong[32:36] = data[28:32]
    assert wrong != actual
    print('dispatch', len(rows), 'entries', len(data), 'bytes, state 4 ->', hex(rows[8]['dest']))
    for lo, hi in [(0x5ab3bad, 0x5ab3bc5), (0x5ab3bf6, 0x5ab3c17),
                   (0x5ab3cea, 0x5ab3d2d), (0x5ab3d38, 0x5ab3d44),
                   (0x5ab3fc6, 0x5ab3fe8), (0x5ab4232, 0x5ab4253)]:
        for va, i in insns.items():
            if lo <= va < hi:
                print(hex(va), i.bytes.hex(), i.mnemonic, i.op_str)
    return rows, data.hex()


def main():
    im = check.image()
    data, fdes, _ = place.image()
    print(place.SHA, sys.version.split()[0], capstone.__version__)
    for site in (0x5a664eb, 0x5a6b1cf, 0x5ab2a85):
        call = im.read(site, 5)
        assert call == b'\xe8' + struct.pack('<i', PC-site-5)
        print('caller', hex(site), call.hex(), [hex(x) for x in im.fde(site)])
    runs = []
    for directory in sys.argv[1:]:
        item = check.select(group(directory), 'Stream$GT$7connect28', 0)
        src, row, fields = placement(im, item, PC)
        result, linked = place.compare(data, fdes, src, row, [fields])
        assert result['hits'] == [(hex(PC), 0)]
        result['entries'], result['placed_table'] = dispatch(item, linked, im.read(BASE, 68))
        runs.append((result, linked))
    assert len(runs) == 2 and runs[0] == runs[1]
    (HERE/'placed.hex').write_text(linked.hex()+'\n', encoding="utf-8")
    (HERE/'results.json').write_text(json.dumps(result, indent=1)+'\n', encoding="utf-8")


if __name__ == '__main__':
    main()
