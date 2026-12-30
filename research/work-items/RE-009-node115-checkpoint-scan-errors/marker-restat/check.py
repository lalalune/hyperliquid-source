"""Map predicate edges by role, without treating differing extents as byte matches."""
from pathlib import Path
import json
import sys

q = Path(__file__).resolve().parent
sys.path.insert(0, str(q.parent))
from verify_scan import Object, SHA256, at, load_image, require, sha, signed, verify_target

im = load_image()
print(SHA256, verify_target(im)['0x4468e30'])
slots = im.relative()
prior = json.loads((q.parents[1] / 'RE-009-node115-checkpoint-home-selection/records.json').read_text(encoding="utf-8"))
refs = {r['start']: r for r in prior['records']}
# Rust field offset -> target field offset and expected object symbol fragment.
pairs = {
    29:(31,'metadata'), 60:(148,'metadata'), 78:(171,'BUILD_MODE'),
    87:(116,'io..error..Error'), 138:(208,'BUILD_MODE'), 157:(228,'BUILD_MODE'),
    164:(235,'anon'), 171:(242,'anon'), 187:(258,'Once4call'),
    203:(273,'io..error..Error'), 211:(281,'_Unwind_Resume'), 217:(287,'panic_in_cleanup'),
}

def extract(directory):
    result = {}
    for path in directory.glob('probe.adapter*.o'):
        obj = Object(path.read_bytes())
        for sec, (name, code, _) in obj.functions.items():
            if 'matches_kind' not in name:
                continue
            require(len(code) == 221 and code[104:114].hex() == 'b800f00000234424403d', 'source mask')
            mode = int.from_bytes(code[114:118], 'little')
            start = {0x4000:0x1500a60, 0x8000:0x1500d20}[mode]
            require(start not in result, 'duplicate')
            _, end = im.exact_fde(start)
            target = at(im, start, end-start)
            ref = refs[start]
            require(target.hex() == ref['target_hex'] and len(target) == 291, 'prior target')
            require(target[0xc4:0xc8] == code[114:118], 'type test')
            dests = {b['offset']:int(b['destination'],16) for b in ref['bindings']}
            fields = []
            for offset, kind, addend, (symbol, _, _) in obj.edges(sec):
                off, fragment = pairs[offset]
                dest = start+off+4+signed(target, off)
                require(dest == dests[off] and fragment in symbol, 'binding')
                require(addend == (20 if dest == 0x64f01d8 else -4), 'addend')
                expected = 4 if fragment in ('io..error..Error','_Unwind_Resume') else (
                    2 if fragment in ('anon','BUILD_MODE') else 9)
                require(kind == expected, 'relocation')
                fields.append(dict(offset=offset, symbol=symbol, kind=kind, addend=addend,
                                   target_offset=off, destination=hex(dest),
                                   callee=hex(slots[dest]) if kind == 9 else None))
            require([x['offset'] for x in fields] == list(pairs), 'all fields')
            require(set(dests)-{x['target_offset'] for x in fields} == {92}, 'target-only memcpy')
            result[start] = code, dict(start=start,end=end,source_length=len(code),
                source_body_sha256=sha(code),target_body_sha256=sha(target),
                relocations=fields, target_only=ref['bindings'][1], matched=False)
    require(set(result) == {0x1500a60,0x1500d20}, 'both predicates')
    return result

w = Path(sys.argv[1])
results = extract(w/'first')
require(results == extract(w/'second'), 'build drift')
rows = []
raw = bytearray()
for start, (code, row) in sorted(results.items()):
    row['source_offset'] = len(raw)
    raw.extend(code)
    rows.append(row)
    print(hex(start), '221/291 extents differ; 12/13 fields paired; target-only memcpy')
for filename, body in [('compiler.hex',raw.hex()), ('records.json',json.dumps(rows,indent=2))]:
    if '--record' in sys.argv:
        (q/filename).write_text(body+'\n', encoding="utf-8")
    require((q/filename).read_text(encoding="utf-8") == body+'\n', 'record drift')
