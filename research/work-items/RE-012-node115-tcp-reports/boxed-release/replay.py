"""Follow both TCP reporters into boxed drop and its unwind-only release."""
import json
from pathlib import Path
import runpy
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
base = runpy.run_path(str(HERE.parents[1]/'RE-012-node115-registry-keys/getter-placement/replay.py'))
key, place = base['key'], base['place']


def build(directory):
    deps = Path(directory)/'release/deps'
    lib, = deps.glob('libtikv_jemallocator-*.rlib')
    obj = deps.parent/'reporter-release.o'
    subprocess.run(['rustc', '+1.95.0', '--edition=2021', '--crate-type=lib', '-O',
                    '--emit=obj', '-L', f'dependency={deps}', '--extern',
                    f'tikv_jemallocator={lib}', HERE/'task.rs', '-o', obj], check=True)
    print(directory, lib.name, place.sha(lib.read_bytes()), place.sha(obj.read_bytes()))
    return key.Object(obj)


def callers(im, fdes, rel):
    rows = []
    for entry, lea, call, table, drop, poll in [
        (0x4780990, 0x4780a73, 0x4780a7d, 0x6497428, 0x4780b20, 0x4781880),
        (0x47833c0, 0x478348c, 0x4783496, 0x6497698, 0x4783670, 0x4784e90),
    ]:
        assert call+5 <= entry+fdes[entry][0] and drop in fdes and poll in fdes
        edge = im.read(lea, 15)
        assert edge == (b'\x48\x8d\x35'+struct.pack('<i', table-lea-7)+
                        b'\x48\x89\xdf\xe8'+struct.pack('<i', 0x15dacd0-call-5))
        raw = im.read(table, 32)
        assert struct.unpack('<4Q', raw) == (0, 336, 8, 0)
        assert (rel[table], rel[table+24]) == (drop, poll)
        rows.append(dict(entry=entry, lea=lea, edge=edge.hex(), table=table,
                         raw=raw.hex(), drop=drop, poll=poll))
    return rows


def compare(obj, data, fdes):
    outer = key.select([obj], 'release_task', 0)
    inner = key.select([obj], 'boxed..Box', 0)
    bindings = {'_rjem_sdallocx': (9, 0x64df4a0), '_Unwind_Resume': (4, 0x63f0a50),
                inner[2]: (4, 0x15e7680)}
    rows, blob = [], bytearray()
    for pc, (_, symbol, section, code), count in [(0x15dacd0, outer, 3), (0x15e7680, inner, 1)]:
        fields, records = [], []
        for off, kind, add, sym in obj.rela(section):
            expected, va = bindings[sym[0]]
            assert kind == expected and add == -4 and code[off:off+4] == bytes(4)
            fields.append((off, va+add))
            records.append([off, kind, add, sym[0], va])
        assert len(fields) == count
        n = fdes[pc][0]
        row = dict(start=pc, end=pc+n, symbol=symbol,
                   target_body_sha256=place.sha(data[pc-4096:pc-4096+n]))
        result, linked = place.compare(data, fdes, code, row, [fields])
        result.update(offset=len(blob), compiler=code.hex(), relocations=records,
                      trials=len(result['trials']))
        rows.append(result)
        blob.extend(linked)
    return rows, blob


if __name__ == '__main__':
    print('RE-012 #3911', place.SHA, sys.version.split()[0])
    data, fdes, rel = place.image()
    im = key.image()
    edges = callers(im, fdes, rel)
    assert rel[0x64df4a0] == 0x635de30
    a, b = [compare(build(d), data, fdes) for d in sys.argv[1:]]
    assert a == b
    assert [r["hits"] for r in a[0]] == [[("0x15d9a70", 0), ("0x15dacd0", 0)],
                                          [("0x15e7650", 0), ("0x15e7680", 0)]]
    for site, wrong in [(0x4780a7d, 0x15d9a70), (0x4783496, 0x15d9a70),
                        (0x15dacd0+86, 0x15e7650)]:
        assert im.read(site, 5) != b"\xe8"+struct.pack("<i", wrong-site-5)
    print("three duplicate-body substitutions rejected")
    (HERE/'placed.hex').write_text(a[1].hex()+'\n', encoding="utf-8")
    report = dict(target=place.SHA, callers=edges, bodies=a[0])
    (HERE/'results.json').write_text(json.dumps(report, indent=1)+'\n', encoding="utf-8")
