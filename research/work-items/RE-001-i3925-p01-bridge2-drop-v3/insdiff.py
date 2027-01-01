"""insdiff.py PACKET: instruction diff of the #115 extent against the saved extent-mismatch rebuild body."""
import sys, json, subprocess, re, difflib, tempfile

def _strict_object_pairs_263_2304(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj


pkt, = sys.argv[1:]
doc = json.load(open(pkt + '/census.json'), object_pairs_hook=_strict_object_pairs_263_2304); w = doc['windows'][0]
body = open(pkt + '/bodies.bin','rb').read()[w['offset']:w['offset'] + w['source_length']]
tmp = tempfile.NamedTemporaryFile(suffix='.bin'); tmp.write(body); tmp.flush()
def norm(lines):
    out = []
    for l in lines:
        m = re.match(r'\s+[0-9a-f]+:\s+(?:[0-9a-f]{2} )+\s*(.*)', l)
        if not m: continue
        t = re.sub(r'\s+', ' ', m.group(1)).strip()
        t = re.sub(r'\s*<[^>]*>', '', t); t = re.sub(r'^(j\w+|call) [0-9a-f]+$', r'\1 X', t); t = re.sub(r'-?0x[0-9a-f]+\(%rip\)', 'RIP', t)
        out.append(t)
    return out
tg = subprocess.run(['objdump','-d','--start-address=%d' % w['start'],'--stop-address=%d' % w['end'],'artifacts/node/115/hl-node'],capture_output=True,text=True).stdout.splitlines()
rb = subprocess.run(['objdump','-D','-b','binary','-mi386:x86-64',tmp.name],capture_output=True,text=True).stdout.splitlines()
a, b = norm(tg), norm(rb)
sm = difflib.SequenceMatcher(None, a, b, autojunk=False)
eq = sum(x.size for x in sm.get_matching_blocks())
print('target instructions', len(a), 'rebuild instructions', len(b), 'equal in sequence (difflib, rel/rip normalised)', eq)
for l in difflib.unified_diff(a, b, 'node115', 'rebuild', n=1, lineterm=''): print(l)
