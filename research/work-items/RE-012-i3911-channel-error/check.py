"""RE-012 #3911. Compare the SendError formatter, including the five jump targets."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.parent/'RE-012-i3911-a-savep'))
from verify_savep import (Driver, Object, SHA256, compare, displacement,
                          eh_frame_records, image, require, row, sections, sha)

FMT, TABLE, SLOT = 0x4775560, 0x7e14a4, 0x64eb1b8
DESTS = [TABLE, 0x7e1623, 0x7e1676, 0x7e1649, 0x7e165b, 0x7e1637]


def build(out, typo=False):
    src = (ROOT/'src/net-utils/src/channel.rs').read_text(encoding="utf-8")
    start = src.index('#[derive', src.index('/// Result layout shared'))
    code = src[start:src.index('#[test]', start)]
    if typo:
        code = code.replace('Oneshot send error', 'Oneshot sent error')
    out.mkdir()
    driver = code + """
fn main() {
    std::hint::black_box(<SendError as std::fmt::Display>::fmt as *const ());
}
"""
    (out/'driver.rs').write_text(driver, encoding="utf-8")
    subprocess.run(['rustc', '+1.95.0', '--edition=2021', '-Copt-level=3', '-Coverflow-checks=yes',
                    '-Clto=thin', '-Cllvm-args=-threads=4', '-Csave-temps', 'driver.rs'],
                   cwd=out, check=True)
    obj, = (Object(p) for p in out.glob('driver.driver.*.o'))
    (name, sec, pos, size, _), = (s for s in obj.symbols if s[4] == 2 and 'SendError' in s[0])
    require('fmt..Display' in name and pos == 0 and size == len(obj.data[sec]) == 144, 'STT_FUNC')
    return obj, name, sec, obj.data[sec]


def unwind(im, info, obj, sec):
    (off, kind, add, _), = (r for r in obj.rela('.eh_frame') if r[3][1] == sec)
    require((kind, add, info['lsda']) == (2, 0, None), 'unwind relocation')
    source = obj.data['.eh_frame']
    pos = off-8
    fde = source[pos:pos+20]
    target = im.blob[info['fde']:info['fde']+20]
    cie = source[:24]
    require(pos+4-int.from_bytes(fde[4:8], 'little') == 0 and
            cie == im.blob[info['cie']:info['cie']+24] and
            fde[:4] == target[:4] == struct.pack('<I', 16) and
            fde[12:] == target[12:] and not any(k.startswith('.gcc_except_table') for k in obj.data),
            'CIE or FDE')
    return dict(frame=info, cie=cie.hex(), source_fde=fde.hex(), target_fde=target.hex())


def bind(im, fn, code, table):
    obj, _, sec, raw = fn
    rels = list(obj.rela(sec))
    require(len(code) == len(raw) and compare(raw, code, [dict(offset=o, kind=k, addend=a)
            for o, k, a, _ in rels])['relocation_qualified'], 'code')
    arms = {}
    for (off, kind, add, sym), dest in zip(rels, DESTS, strict=True):
        require((kind, add, sym[2], displacement(FMT, code, off)) == (2, -4, 0, dest), 'PC32')
        data = obj.data[sym[1]]
        if dest == TABLE:
            require(len(data) == len(table) == 20 and off == 6, 'jump table')
            jumps = list(obj.rela(sym[1]))
            continue
        # RIP displacement at arm +14, followed by mov edx, length and jmp rax.
        arm = off-14
        require(code[arm:off] == bytes.fromhex('488b3e488b4608488b4018488d35') and
                code[off+4:off+11] == b'\xba'+struct.pack('<I', len(data))+b'\xff\xe0', 'tail dispatch')
        require(data == im.read(dest, len(data)), 'literal')
        arms[arm] = dict(arm=FMT+arm, field=off, address=dest, text=data.decode())
    tags = []
    for tag, (off, kind, add, sym) in zip(range(5), jumps, strict=True):
        # PC32 uses S+A-P. The dispatcher adds the table base, so subtract the row offset.
        delta = struct.unpack_from('<i', table, off)[0]
        require((off, kind, sym[1], sym[2], add-off) == (4*tag, 2, sec, 0, TABLE+delta-FMT),
                'jump target')
        tags.append(dict(tag=tag, addend=add, delta=delta, **arms[add-off]))
    require(len({v['arm'] for v in tags}) == 5, 'distinct arms')
    return tags


def reject(cause, *args):
    try:
        bind(*args)
    except ValueError as exc:
        require(str(exc) == cause, 'wrong rejection')
    else:
        raise ValueError('accepted corruption')


def run(im, fn, info):
    rec = row(im, Driver, FMT, fn, 0)
    code, table = bytes.fromhex(rec['target']), im.read(TABLE, 20)
    rec.update(component='transport', function='display', table=table.hex(),
               tags=bind(im, fn, code, table), unwind=unwind(im, info, fn[0], fn[2]))
    return rec


def register(report):
    spec = importlib.util.spec_from_file_location(
        'forwarders', HERE.parent/'RE-012-node115-channel-forwarder-workers/rebuild.py')
    reg = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(reg)
    reg.PACKET = reg.LINK.PACKET = HERE
    reg.LINK.REL = HERE.relative_to(ROOT).as_posix()
    reg.LINK.ID = 'transport-channel-error'
    reg.LINK.FUNCTIONS = {'display': (FMT, 'Channel send and receive error Display')}
    reg.SHARD = ROOT/'research/byte-windows/fp-transport.json'
    pretty = reg.SHARD.read_text(encoding="utf-8").startswith('{\n  "schema_version"')
    reg.register(report)
    if pretty:
        reg.SHARD.write_text(json.dumps(json.loads(reg.SHARD.read_text(encoding="utf-8")), indent=2)+'\n', encoding="utf-8")


def main(work):
    im = image()
    require(sha(im.blob) == SHA256, 'node #115')
    info, = (r for r in eh_frame_records(im.blob, sections(im.blob))[1] if r['start'] == FMT)
    require(info['end'] == FMT+144, 'extent')
    caller = im.read(0x5a81cc0, 29)
    require(im.read(0x5a81c47, 9).hex() == '48ff4f10c644240700' and
            caller[:13].hex() == '488d4424074889442460488b05' and
            displacement(0x5a81cc0, caller, 13) == SLOT and im.relative()[SLOT] == FMT and
            caller[17:25].hex() == '4889442468488d05' and
            displacement(0x5a81cc0, caller, 25) == 0x44eac4 and
            im.read(0x44eac4, 29) == b'\x1aclient block send failed: \xc0\0', 'caller')
    first, second = build(work/'one'), build(work/'two')
    rec = run(im, first, info)
    require(rec == run(im, second, info) and first[3] == second[3], 'two builds')
    code, table = bytes.fromhex(rec['target']), bytes.fromhex(rec['table'])
    control = build(work/'wrong', True)
    require(first[3] == control[3], 'control instructions')
    reject('literal', im, control, code, table)
    fields = {i for r in rec['relocations'] for i in range(r['offset'], r['offset']+4)}
    for pos in range(len(code)):
        bad = bytearray(code)
        bad[pos] ^= 1
        reject('PC32' if pos in fields else 'code', im, first, bad, table)
    for pos in range(len(table)):
        bad = bytearray(table)
        bad[pos] ^= 1
        reject('jump target', im, first, code, bad)
    for bad in (code[:-1], code+b'\0'):
        reject('code', im, first, bad, table)
    return dict(target_sha256=SHA256, caller=caller.hex(), slot=SLOT, records=[rec]), first[3]


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('work', type=Path)
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--register', action='store_true')
    args = parser.parse_args()
    args.work.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=args.work) as tmp:
        report, raw = main(Path(tmp))
    for name, data in [('records.json', (json.dumps(report, sort_keys=True, indent=2)+'\n').encode()),
                       ('rebuilt.bin', raw)]:
        if args.write:
            (HERE/name).write_bytes(data)
        require((HERE/name).read_bytes() == data, name)
    if args.register:
        register(report)
    print(HERE.name, SHA256, 'two builds equal')
    print(hex(FMT), len(raw), report['records'][0]['comparison'])
    print('Rejected changed oneshot literal, 144 code flips, 20 jump table flips, two extent changes.')
