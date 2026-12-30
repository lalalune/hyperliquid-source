"""Rebuild the owned directory set callback at the no-heights branch."""
import json
from pathlib import Path
import sys
import capstone

q = Path(__file__).resolve().parent
sys.path.insert(0, str(q.parents[1] / "RE-009-node115-db-shard-guards"))
from verify import Object, SHA256, at, compare, load_image, relative, require, sha

im = load_image()
a = 0x457dcf0
helper = 0x41c6d50
require(im.exact_fde(0x4468e30) == (0x4468e30, 0x44699c0), "scan")
require(relative(im, 0x446968e, b'\x48\x8d\x05') == a, "callback")
require(im.exact_fde(a) == (a, a + 181) and
        im.exact_fde(helper) == (helper, helper + 585), "FDEs")
t = at(im, a, 181)
old, = [r for r in json.loads((q.parent/'records.json').read_text(encoding="utf-8"))['records']
        if r['start'] == a]
require(old['source_size'] == 866 and old['target_hex'] == t.hex(), "baseline")
print(SHA256, sys.version.split()[0], capstone.__version__, "old", old['source_size'])
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
for start, data in [(0x446968e, at(im, 0x446968e, 7)), (a, t)]:
    decoded = list(md.disasm(data, start))
    require(sum(i.size for i in decoded) == len(data), "decode")
    for i in decoded:
        print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str or '-')

def extract(folder):
    def read(pattern):
        path, = folder.glob(pattern)
        return Object(path.read_bytes())
    obj = read("main.main.*.o")
    core = read("main.core-*.o")
    caller, = [s for s in obj.functions if "10diagnostic17" in s]
    edge, = [e for e in obj.edges(caller) if "BTreeSet" in e[3][0] and "Debug" in e[3][0]]
    off, k, d, (_, sec, p) = edge
    require((k, d, p) == (2, -4, 0), "callback relocation")
    print(caller, off, sec)
    label, body, _ = obj.functions[sec]
    fields = []
    for o, k, d, (sym, s, p) in obj.edges(sec):
        require((d, p) == (-4, 0), "operand base")
        dest = {23: 0x46eadb, 134: helper, 161: 0x46e84c}[o]
        if o == 134:
            require(k == 4 and "DebugSet7entries" in s, "callee")
            child = obj.functions[s][1]
            print("entries extent miss", len(child), sha(child), 585, sha(at(im, helper, 585)))
        else:
            section, = [section for name, section, pos in core.labels if name == sym and pos == 0]
            literal = core.data[section]
            require(k == 2 and literal == at(im, dest, 1) == (b'{' if o == 23 else b'}'), "brace")
            print(sym, hex(dest), literal.hex())
        fields.append(dict(offset=o, width=4, kind=k, addend=d, symbol=sym, reference=hex(dest)))
    require([f['offset'] for f in fields] == [23, 134, 161], "relocations")
    return label, body, fields

w = Path(sys.argv[1])
label, body, fields = extract(w/'a')
require((label, body, fields) == extract(w/'b'), "build drift")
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
print(result, "rejected 181 mutations and truncation")
record = dict(target_sha256=SHA256, address=hex(a), size=len(t), target_body_sha256=sha(t),
              source="compiler.hex", offset=0, source_length=len(body), source_sha256=sha(body),
              dependency="rust-alloc", label=label, raw_match=body == t, fields=fields, comparison=result)
for file, text in [('compiler.hex', body.hex()), ('records.json', json.dumps([record], indent=2))]:
    if '--record' in sys.argv:
        (q/file).write_text(text+'\n', encoding="utf-8")
    require((q/file).read_text(encoding="utf-8") == text+'\n', "drift")
