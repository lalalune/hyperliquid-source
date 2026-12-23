"""variants.py ADDR: the strings a #115 serde field or variant visit_str accepts, found by walking its byte compares. Handles the jump-table form only."""
import sys, re, capstone, struct
from pathlib import Path; sys.path.insert(0, str(next(p for p in Path(__file__).resolve().parents if (p / 'tools/byte_progress.py').is_file()) / 'research/work-items/RE-010-alt-action-deserializers'))
import rebuild as R
img = R.Image(R.NODE.read_bytes()); md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
a = int(sys.argv[1], 0); ins = {i.address: i for i in md.disasm(img.at(a, img.ends[a] - a), a)}
order = sorted(ins); nxt = {x: order[k + 1] for k, x in enumerate(order[:-1])}
out = []
def walk(pc, n, chars, eax, rax, rcx, depth=0):
    while True:
        if depth > 4000 or pc not in ins: return
        i = ins[pc]; m, o = i.mnemonic, i.op_str; depth += 1
        if m == 'lea' and o == 'rax, [rdx - 7]': rax = ('len', -7)
        elif m == 'lea' and o.startswith('rax, [rdx'):
            rax = ('len', int(re.search(r'([+-] 0x[0-9a-f]+|[+-] \d+)', o)[0].replace(' ', ''), 0))
        elif m == 'cmp' and o.startswith('rax,'): flag = ('rax', int(o.split(',')[1], 0))
        elif m == 'cmp' and o.startswith('rdx,'): flag = ('rdx', int(o.split(',')[1], 0))
        elif m == 'ja' and n is None:
            lim = flag[1]; off = rax[1]
            for L in range(off * -1, off * -1 + lim + 1): walk(nxt[pc], L, chars, eax, ('idx', L + off), rcx, depth)
            return
        elif m in ('jne', 'je') and flag[0] == 'rdx' and n is None:
            t = int(o, 0); L = flag[1]
            if m == 'jne': walk(nxt[pc], L, chars, eax, rax, rcx, depth); return  # other lengths: treat as fail
            walk(t, L, chars, eax, rax, rcx, depth); return
        elif m == 'lea' and o.startswith('rcx, [rip'): rcx = i.address + i.size + int(re.search(r'([+-]) 0x([0-9a-f]+)', o)[0].replace(' ', ''), 16) if False else i.address + i.size + (1 if '+' in o else -1) * int(re.search(r'0x([0-9a-f]+)', o)[1], 16)
        elif m == 'movsxd' and 'rcx + rax*4' in o:
            rax = ('ent', struct.unpack('<i', img.at(rcx + 4 * rax[1], 4))[0])
        elif m == 'add' and o == 'rax, rcx': rax = ('tgt', rcx + rax[1])
        elif m == 'jmp' and o == 'rax': pc = rax[1]; continue
        elif m == 'cmp' and o.startswith('byte ptr [rsi'):
            k = re.search(r'rsi \+ (0x[0-9a-f]+|\d+)\]', o); k = int(k[1], 0) if k else 0
            flag = ('byte', k, int(o.split(',')[1], 0))
        elif m == 'movzx' and o.startswith('eax, byte ptr [rsi'):
            k = re.search(r'rsi \+ (0x[0-9a-f]+|\d+)\]', o); eax = int(k[1], 0) if k else 0
        elif m == 'cmp' and o.startswith('eax,'): flag = ('eax', eax, int(o.split(',')[1], 0))
        elif m in ('jne', 'je') and flag[0] in ('byte', 'eax'):
            k, c = flag[1], flag[2]; t = int(o, 0)
            eq, ne = (nxt[pc], t) if m == 'jne' else (t, nxt[pc])
            if k in chars:
                pc = eq if chars[k] == c else ne; continue
            walk(eq, n, {**chars, k: c}, eax, rax, rcx, depth)
            pc = ne; continue
        elif m == 'mov' and o.startswith('word ptr [rdi], '):
            v = int(o.split(', ')[1], 0); s = ''.join(chr(chars.get(j, 63)) for j in range(n))
            out.append((v >> 8, s)); return
        elif m in ('ret', 'call') or m.startswith('j'):
            if m.startswith('j') and m != 'jmp': pass
            if m == 'jmp' and o.startswith('0x'): pc = int(o, 0); continue
            if m in ('ret', 'call'): return
        pc = nxt.get(pc)
walk(a, None, {}, None, None, None)
for v, s in sorted(set(out)): print(v, s)
