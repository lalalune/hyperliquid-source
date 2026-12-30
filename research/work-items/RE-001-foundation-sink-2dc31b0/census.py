"""Static #115 snapshot sink proof. Run from root after building both RE-001 inserts."""
import importlib.util
import io
import json
import subprocess
import struct
import sys
from pathlib import Path

import capstone
from elftools.elf.elffile import ELFFile

BASE = Path("research/work-items/RE-001-foundation-insert-2dc2a60")
sys.path.insert(0, "tools")
spec = importlib.util.spec_from_file_location("insert", BASE / "census.py")
insert = importlib.util.module_from_spec(spec)
spec.loader.exec_module(insert)
HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
WINDOW_PREFIX = 'node115-foundation-sink-stride-'
TARGETS = [0x2dc31b0]
from fde_extents import fde_extents

sha = insert.sha


def build_delta(records, bodies_sha, census_sha):
    blob, doc = (str(HERE / f) for f in ('bodies.bin', 'census.json'))
    r, = records
    window = dict(id=WINDOW_PREFIX + '2dc31b0', target='node115', component='foundation',
                  label='L1Map insert (0x2dc31b0), distinct Swap200 layout with nine redirected fields including cleanup 0x2dd80f0 and 0x2428930',
                  start=r['start'], end=r['end'], target_body_sha256=r['target_body_sha256'],
                  source=dict(path=blob, encoding='binary', offset=0, length=r['end']-r['start'],
                              body_sha256=r['source_body_sha256']),
                  source_kind='Rust insert with stand-in snapshot layout, concrete types unresolved',
                  boundary_basis='Complete #115 FDE and rustc 1.95.0 FUNC with separate stride-200 and stride-208 cleanup paths.',
                  evidence=doc, relocations=dict(path=doc, pointer=['records', 0, 'relocations']))
    return dict(windows=[window], evidence_sha256={blob: bodies_sha, doc: census_sha})


image = Path("artifacts/node/115/hl-node").read_bytes()
assert sha(image) == insert.SHA
frames = {f['start']: f for f in fde_extents(image)[1]}
elf = ELFFile(io.BytesIO(image))
decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def read(a, n):
    off, = elf.address_offsets(a, n)
    return image[off:off+n]


def sink(root, start, stride, va):
    layout = f'Swap{stride}'
    code, fields, symbol, names, lsda, cie, fde, helpers = insert.extract(root, layout)
    a, b, c, d, e, g, h, k = insert.CASES[start][2]
    dests = [a, b, 0x24cb1e0, c, d, e, insert.FREE, insert.FREE, b, insert.MEMCMP,
             insert.FREE, g, insert.MESSAGE, insert.LOCATION, insert.EXPECT, insert.MESSAGE,
             insert.LOCATION, insert.EXPECT, insert.FREE, insert.FREE, h, insert.PANIC,
             k, insert.RESUME, insert.PANIC]
    assert frames[start]['end'] == start + 1872
    assert insert.compare(start, read(start, 1872), code, fields, dests)
    drop, rel, refs = helpers[20]
    assert len(drop) == frames[h]['end'] - h == 952
    assert h == (0x2dd80f0 if stride == 200 else 0x2dd7600)
    vec, = {n for n in refs if f'Elem{stride}' in n}
    offsets = [r['offset'] for r, name in zip(rel, refs, strict=True) if name == vec]
    assert offsets == [0x30b, 0x317, 0x39e]
    for off in offsets:
        assert insert.destination(read(h, 952), h, off) == va
    print(hex(start), '->', hex(h), '->', hex(va), vec, flush=True)
    choices = []
    for path in sorted((root/'snapshot').glob('probe.probe*.o')):
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        table = obj.get_section_by_name('.symtab')
        if not any(x.name == names[20] and x["st_size"] for x in table.iter_symbols()):
            continue
        for s in table.iter_symbols():
            if s.name == vec and s['st_size']:
                choices.append((obj, s))
    (obj, s), = choices
    assert s['st_info']['type'] == 'STT_FUNC' and s['st_value'] == 0
    sec = obj.get_section(s['st_shndx'])
    body = sec.data()
    frame = frames[va]
    assert frame['section'] == '.text' and frame['end'] == va + len(body)
    assert len(body) == s['st_size'] == 202
    t = read(va, len(body))
    syms = obj.get_section_by_name('.symtab')
    masks, symbols = [], []
    for r in obj.get_section_by_name('.rela'+sec.name).iter_relocations():
        ref = syms.get_symbol(r['r_info_sym'])
        symbols.append(ref.name or obj.get_section(ref['st_shndx']).name)
        assert r['r_addend'] == -4
        masks.append(dict(offset=r['r_offset'], kind=r['r_info_type'], width=4, addend=-4))
    calls = [i for i in decoder.disasm(t, va) if i.mnemonic == 'call' or i.bytes[:2] == b'\xff\x25']
    for i, f in zip(calls, masks, strict=True):
        assert i.address-va+i.size-4 == f['offset']
        assert i.bytes[:-4] in (b'\xe8', b'\xff\x15', b'\xff\x25')
    print(hex(va), symbols, [m['offset'] for m in masks], flush=True)
    expected = [0x230af10, insert.FREE, 0x230af10, insert.FREE, insert.RESUME, insert.PANIC]
    assert insert.compare(va, t, body, masks, expected)
    assert [m['kind'] for m in masks] == [4, 9, 4, 9, 4, 9]
    assert 'Node168' in symbols[0] and symbols[0] == symbols[2]
    assert symbols[1] == symbols[3] == '_rjem_sdallocx'
    assert symbols[4] == '_Unwind_Resume' and 'panic_in_cleanup' in symbols[5]
    print('raw', sum(x == y for x, y in zip(t, body)), 'outside', 202-4*len(masks), flush=True)
    ls = obj.get_section_by_name('.gcc_except_table.' + vec)
    assert ls.data() and read(frame['lsda'], ls.data_size) == ls.data()
    assert not obj.get_section_by_name('.rela' + ls.name)
    frame_sec = obj.get_section_by_name(".eh_frame")
    pos, = [r["r_offset"] for r in obj.get_section_by_name(".rela.eh_frame").iter_relocations()
            if syms.get_symbol(r["r_info_sym"])["st_shndx"] == s["st_shndx"]]
    src = insert.record(frame_sec.data(), pos - 8)
    target = insert.record(read(frame["fde"], 256), 0)
    assert src[12:17] == target[12:17] and src[16] == 4
    assert src[21:].rstrip(b"\0") == target[21:].rstrip(b"\0")
    assert frame["fde"] + 17 + struct.unpack_from("<i", target, 17)[0] == frame["lsda"]
    print("FDE", src.hex(), target.hex(), flush=True)
    print('LSDA', hex(frame['lsda']), ls.data().hex(), flush=True)
    for bad in [t[:-1], t+b'\0']:
        assert not insert.compare(va, bad, body, masks, expected)
    for j in range(len(body)):
        bad = bytearray(t)
        bad[j] ^= 1
        assert not insert.compare(va, bad, body, masks, expected)
    for off in (0x27, 0x51, 0x87, 0xad):
        assert int.from_bytes(t[off:off+4], 'little') == stride
    result = dict(start=start, end=start+len(code), symbol=symbol, source_offset=0,
                  target_body_sha256=sha(read(start, len(code))), source_body_sha256=sha(code),
                  raw_equal=sum(x == y for x, y in zip(read(start, len(code)), code)),
                  relocations=fields, destinations=dests, source_references=names,
                  fde=frames[start], lsda=lsda.hex(), cleanup=h, vector_drop=dict(
                      fde=frame, symbol=vec, references=offsets, source_body_sha256=sha(body),
                      target_body_sha256=sha(t), relocations=masks, destinations=expected,
                      symbols=symbols, lsda=ls.data().hex()))
    return result, code, body


def main():
    if not __debug__:
        raise SystemExit("Assertions required")
    roots = [Path(p).resolve() for p in sys.argv[1:3]]
    assert len(set(roots)) == 2
    # Includes both insert unwind records, direct callers, locations, both 952 B drops
    # for each sink, distinct call bindings and corruption controls.
    cmd = [sys.executable, '-B', str(BASE/'census.py'), *roots]
    replay = subprocess.check_output(cmd)
    assert replay == (BASE/'qualified.log').read_bytes()
    print(insert.SHA, 'parent comparison replay', sha(replay), flush=True)
    results = []
    for stride, start, va in [(200, 0x2dc31b0, 0x2ddb800), (208, 0x2dc2a60, 0x2ddb3a0)]:
        result = sink(roots[0], start, stride, va)
        assert result == sink(roots[1], start, stride, va)
        results.append(result)
    (row, code, vec), (other, twin, control) = results
    assert code == twin and row['symbol'] != other['symbol']
    assert [i for i, (x, y) in enumerate(zip(vec, control, strict=True)) if x != y] == [0x27, 0x51, 0x87, 0xad]
    for r, wrong in [(row, control), (other, vec)]:
        v = r['vector_drop']
        a = v['fde']['start']
        assert not insert.compare(a, read(a, 202), wrong, v['relocations'], v['destinations'])
    print('crossed vector cleanups rejected at +27, +51, +87, +ad (hex)', flush=True)
    doc = dict(target_sha256=insert.SHA, records=[row], control=other['vector_drop'])
    for name, data in [('census.json', (json.dumps(doc, indent=2)+'\n').encode()), ('bodies.bin', code)]:
        if '--write' in sys.argv:
            (HERE/name).write_bytes(data)
        assert (HERE/name).read_bytes() == data
        print(name, sha(data), flush=True)


if __name__ == '__main__':
    main()
