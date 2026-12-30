"""Follow scan_message diagnostic callbacks across ThinLTO units."""
import json
from pathlib import Path
import sys
import capstone

q = Path(__file__).resolve().parent
sys.path.insert(0, str(q.parents[1] / "RE-009-node115-db-shard-guards"))
from verify import Object, SHA256, at, compare, load_image, relative, require, sha

im = load_image()
slots = im.relative()
require(im.exact_fde(0x4468e30) == (0x4468e30, 0x44699c0), "scan")
print(SHA256, sys.version.split()[0], capstone.__version__)

def measure(a, size, owner, sec, expected, dependency):
    require(im.exact_fde(a) == (a, a+size), "extent")
    t = at(im, a, size)
    label, body, _ = owner.functions[sec]
    fields = []
    for o, k, d, (sym, s, pos) in owner.edges(sec):
        kind, dest = expected[o]
        require((k, d, pos) == (kind, -4, 0), "operand")
        fields.append(dict(offset=o, width=4, kind=k, addend=d, symbol=sym, reference=hex(dest)))
    require([f['offset'] for f in fields] == sorted(expected), "relocations")
    result = compare(body, t, fields)
    require(result['relocation_qualified'], "body")
    mask = {j for f in fields for j in range(f['offset'], f['offset']+4)}

    def valid(data):
        if len(data) != len(body) or any(x != y and j not in mask for j, (x, y) in enumerate(zip(data, body))):
            return False
        for f in fields:
            o = f['offset']
            if a + o + 4 + int.from_bytes(data[o:o+4], 'little', signed=True) != int(f['reference'], 16):
                return False
        return True

    require(valid(t) and not valid(t[:-1]), "extent")
    for j in range(len(t)):
        bad = bytearray(t)
        bad[j] ^= 1
        require(not valid(bad), "mutation")
    print(hex(a), size, result, "rejected byte mutations and truncation")
    record = dict(target_sha256=SHA256, address=hex(a), size=len(t), target_body_sha256=sha(t),
                  source="compiler.hex", offset=0, source_length=len(body), source_sha256=sha(body),
                  dependency=dependency, label=label, raw_match=body == t, fields=fields, comparison=result)
    record['target_hex'] = t.hex()
    return record, body

def extract(folder):
    symbols = {}
    for path in sorted(folder.glob("main.*.o")):
        if not path.read_bytes().startswith(b'\x7fELF'):
            continue
        obj = Object(path.read_bytes())
        for name, sec, pos in obj.labels:
            if sec and name and name != sec and not pos:
                symbols[name] = obj, sec
    def resolve(owner, ref):
        name, sec, pos = ref
        require(not pos, 'interior')
        return (owner, sec) if sec else symbols[name]
    (obj, caller), = [v for k, v in symbols.items() if "12scan_message17" in k]
    edges = [e for e in obj.edges(caller) if 'Vec' in e[3][0] and 'Debug' in e[3][0]]
    specs = [(0x44694bd, 0x3d9ea90, 84, 0x64821a0, 0x44dbc00, 20),
             (0x44694ce, 0x3d9e9c0, 79, 0x6482240, 0x44dbb60, 23)]
    rows = []
    for edge, (site, a, off, vt, method, size) in zip(edges, specs, strict=True):
        require(relative(im, site, b'\x48\x8d\x05') == a and edge[1:3] == (2, -4), 'caller')
        ob, s = resolve(obj, edge[3])
        print(caller, edge[0], hex(site), at(im, site, 7).hex(), hex(a))
        refs = {o: ref for o, _, _, ref in ob.edges(s)}
        for o, addr, literal in [(39, 0x46eadc, b'['), (175, 0x46e84e, b']')]:
            unit, section = resolve(ob, refs[o])
            require(unit.data[section] == at(im, addr, 1) == literal, 'bracket')
        require('DebugList5entry' in refs[off+15][0] and slots[0x64dfa40] == 0x167e150, 'entry')
        table, key = resolve(ob, refs[off])
        require(table.data[key] == at(im, vt, 32) and slots[vt+24] == method, 'table')
        (pos, kind, add, ref), = table.edges(key)
        require((pos, kind, add) == (24, 1, 0), 'method')
        child, name = resolve(table, ref)
        tail, = child.edges(name)
        require('Debug3fmt' in tail[3][0] and slots[0x64df700] == 0x1689750, 'string')
        print(hex(vt), table.data[key].hex(), hex(method))
        rows.append(measure(a, 205, ob, s, {39: (2, 0x46eadc), off: (2, vt),
                            off+15: (9, 0x64dfa40), 175: (2, 0x46e84e)}, 'rust-alloc'))
        rows.append(measure(method, size, child, name, {size-4: (9, 0x64df700)}, 'rust-core'))
    return rows

def run():
    w = Path(sys.argv[1])
    rows = extract(w/'first')
    require(rows == extract(w/'second'), "build drift")
    records = []
    data = b''
    for record, code in rows:
        record['offset'] = len(data)
        data += code
        records.append(record)
    for file, text in [('compiler.hex', data.hex()), ('records.json', json.dumps(records, indent=2))]:
        if '--record' in sys.argv:
            (q/file).write_text(text+'\n', encoding="utf-8")
        require((q/file).read_text(encoding="utf-8") == text+'\n', "drift")

if __name__ == '__main__':
    run()
