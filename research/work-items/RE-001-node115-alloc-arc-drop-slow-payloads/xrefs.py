"""Static xref scan of node 115 (read only): direct rel32 calls, 8-byte pointers and GOT call/jmp sites for each address argument."""
import sys, re, struct
from elftools.elf.elffile import ELFFile
f = open('artifacts/node/115/hl-node', 'rb'); e = ELFFile(f)
t = e.get_section_by_name('.text'); a = t['sh_addr']; d = t.data()
tg = [int(x, 16) for x in sys.argv[1:]]
calls = dict((x, []) for x in tg)
for m in re.finditer(b'\xe8', d):
    p = m.start()
    if p + 5 > len(d): break
    v = a + p + 5 + struct.unpack('<i', d[p+1:p+5])[0]
    if v in calls: calls[v].append(hex(a + p))
B = open('artifacts/node/115/hl-node', 'rb').read()
for x in tg:
    pk = struct.pack('<Q', x)
    offs = [m.start() for m in re.finditer(re.escape(pk), B)]
    vas = []
    for o in offs:
        for s in e.iter_sections():
            if s['sh_offset'] <= o < s['sh_offset'] + s['sh_size'] and s['sh_type'] != 'SHT_NOBITS':
                vas.append((s.name, hex(s['sh_addr'] + o - s['sh_offset'])))
    print(hex(x), 'direct calls', len(calls[x]), 'pointer sections', sorted(set(v[0] for v in vas)))
rs = e.get_section_by_name('.rela.dyn')
slots = dict()
for x in tg:
    pk = struct.pack('<Q', x)
    for m in re.finditer(re.escape(pk), B):
        o = m.start()
        if rs['sh_offset'] <= o < rs['sh_offset'] + rs['sh_size'] and (o - rs['sh_offset']) % 24 == 16:
            slots[struct.unpack('<Q', B[o-16:o-8])[0]] = x
users = dict((x, []) for x in tg)
for m in re.finditer(b'\xff[\x15\x25]', d):
    p = m.start()
    if p + 6 > len(d): break
    v = a + p + 6 + struct.unpack('<i', d[p+2:p+6])[0]
    if v in slots: users[slots[v]].append(hex(a + p))
for s, x in slots.items(): print(hex(x), 'GOT slot', hex(s), 'call/jmp sites', len(users[x]), users[x])
