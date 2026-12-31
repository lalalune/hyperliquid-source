"""Offline RE-010 #3924. Run from repository root with Python 3."""
import csv
import hashlib
import io
import json
import struct
import subprocess
import tempfile
from pathlib import Path

import capstone
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
COPIES = [
    ('central', 0x2bda7c0, 0x2bdbaa0, 0x2399250, 0x42ad),
    ('timed', 0x54a3a00, 0x55f99b0, 0x58c17e0, 0x42ad),
    ('recording', 0x54a2f90, 0x55faa80, 0x58c1870, 0x4e1d),
]
LEADS = {0x5868ec0, 0x5869130, 0x59d9db0, 0x59da050, 0x2cfe960, 0x58c0ca0,
         0x58c0f80, 0x5869820, 0x5869b50, 0x283c2d0, 0x55fbc70, 0x55fbfe0,
         0x55f52d0, 0x4fe9d90, 0x4fea170, 0x285c300}


def _strict_object_pairs_219_0004(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def rows(path):
    with open(path) as f:
        yield from csv.DictReader(f, delimiter='\t')


image = Path('artifacts/node/115/hl-node').read_bytes()
require(sha(image) == SHA, 'target')
elf = ELFFile(io.BytesIO(image))
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
fde = {int(x['start_va'], 16): (int(x['end_va'], 16), int(x['fde_va'], 16))
       for x in rows('work/index/node-115-fde.tsv')}
relative = {r['r_offset']: r['r_addend'] for r in elf.get_section_by_name('.rela.dyn').iter_relocations()
            if r['r_info_type'] == 8 and r['r_info_sym'] == 0}


def read(section, va, size):
    s = elf.get_section_by_name(section)
    off = va - s['sh_addr']
    require(0 <= off <= s['sh_size'] - size, section)
    return image[s['sh_offset'] + off:s['sh_offset'] + off + size]


def body(a):
    end, pos = fde[a]
    # #115 uses PC-relative signed 32-bit initial locations in these FDEs.
    length, cie, delta, extent = struct.unpack('<IIiI', read('.eh_frame', pos, 16))
    require(length >= 12 and cie and pos + 8 + delta == a and a + extent == end,
            f'unwind {a:#x}')
    return read('.text', a, extent)


def decode(a):
    code = body(a)
    ins = {p: (n, m, o) for p, n, m, o in md.disasm_lite(code, a)}
    require(sum(x[0] for x in ins.values()) == len(code), f'decode {a:#x}')
    return ins


def rip(p, n):
    return p + n + struct.unpack('<i', read('.text', p + n - 4, 4))[0]


def table(a):
    ins = decode(a)
    keys = list(ins)
    j, = [i for i, p in enumerate(keys) if ins[p][1:] == ('jmp', 'rcx')]
    base, load, add = keys[j-3:j]
    require(ins[base][1] == 'lea' and ins[base][2].startswith('rax, [rip')
            and ins[load][1:] == ('movsxd', 'rcx, dword ptr [rax + rcx*4]')
            and ins[add][1:] == ('add', 'rcx, rax'), 'switch consumer')
    t = rip(base, ins[base][0])
    arms = [t + d for d in struct.unpack('<92i', read('.rodata', t, 368))]
    require(len(set(arms)) == 92 and set(arms) <= ins.keys(), 'table')
    return ins, t, arms


def calls(ins, start, first=False):
    """Normal CFG. Stop each router path at its first call, including GOT calls."""
    pending, seen, found = [start], set(), {}
    while pending:
        p = pending.pop()
        if p in seen:
            continue
        seen.add(p)
        n, m, o = ins[p]
        if m == 'call':
            if o.startswith('0x'):
                found[p] = int(o, 16)
            elif 'rip' in o:
                found[p] = relative.get(rip(p, n))
            if first or p + n not in ins:
                continue
        if m.startswith('j'):
            pending.append(int(o, 16))
        if m not in ('jmp', 'ret', 'ud2', 'int3'):
            pending.append(p + n)
    return found


def build(recording):
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        path = Path(tmp) / 'guard.o'
        cmd = ['rustc', '+1.95.0', '--edition=2021', '-O', '--crate-type=lib', '--emit=obj']
        if recording:
            cmd += ['--cfg', 'recording']
        subprocess.run(cmd + [HERE / 'guard.rs', '-o', path], check=True)
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        sym, = [s for s in obj.get_section_by_name('.symtab').iter_symbols()
                if '7guarded' in s.name and s['st_info']['type'] == 'STT_FUNC']
        sec = obj.get_section(sym['st_shndx'])
        code = sec.data()
        require(sym['st_size'] == len(code) == 129 and sym['st_value'] == 0, 'FUNC extent')
        rel = obj.get_section_by_name('.rela' + sec.name)
        r, = rel.iter_relocations()
        target = obj.get_section(rel['sh_link']).get_symbol(r['r_info_sym'])
        name = obj.get_section(target['st_shndx']).name
        require('10downstream' in name and target['st_value'] == 0 and
                (r['r_offset'], r['r_info_type'], r['r_addend']) == (30, 4, -4)
                and code[29] == 0xe8, 'PLT32')
        return code, dict(offset=30, width=4, kind=4, symbol=name, addend=-4)


def placed(code, addr, dest, relocation):
    i = relocation['offset']
    result = bytearray(code)
    struct.pack_into('<i', result, i, dest + relocation['addend'] - (addr + i))
    return result


def compare(expected, observed):
    require(expected == observed, 'placed bytes')


def prove():
    entries = {(x['copy'], int(x['index'])): x for x in rows(
        HERE.parent / 'RE-010-node115-action-entry-inventory/entries.tsv')}
    scope, leads = set(), []
    for copy, outer, inner, guard, field in COPIES:
        scope.update([outer, inner, guard])
        routers = [table(outer), table(inner)]
        for i in range(92):
            row = entries[copy, i]
            for (ins, _, arms), key in zip(routers, ('wrapper_va', 'handler_va')):
                if row[key] == '-':
                    require(key == 'handler_va' and i == 0, 'missing arm')
                    continue
                dest = int(row[key], 16)
                require(dest in calls(ins, arms[i], True).values(), f'{copy} {key} {i}')
                scope.add(dest)
            wrapper = int(row['wrapper_va'], 16)
            if row['handler_va'] != '-' and int(row['handler_va'], 16) in LEADS:
                handler = int(row['handler_va'], 16)
                require(handler in calls(decode(wrapper), wrapper).values(), 'lead edge')
                leads.append(handler)
        ins, t, arms = routers[1]
        p = arms[75]
        require(ins[p][1:] == ('cmp', f'byte ptr [r15 + {field:#x}], 0'), 'inner flag')
        branch = p + ins[p][0]
        require(ins[branch][1] == 'je' and ins[int(ins[branch][2], 16)][1:] ==
                ('mov', 'word ptr [rsp + 0x80], 0x92'), 'disabled')
        site = branch + ins[branch][0]
        for op in [('add', 'r12, 8'), ('mov', 'rdi, rsp'), ('mov', 'rsi, r15'),
                   ('mov', 'rdx, r13'), ('mov', 'rcx, r12')]:
            require(ins[site][1:] == op, 'inner arguments')
            site += ins[site][0]
        require(ins[site][:2] == (5, 'call') and ins[site+5][1:] ==
                ('cmp', 'word ptr [rsp], 0x1a2'), 'inner result')
        handler = int(ins[site][2], 16)
        wrapper = int(entries[copy, 75]['wrapper_va'], 16)
        edges = calls(decode(wrapper), wrapper)
        caller, = [q for q, a in edges.items() if a == guard]
        # Check the final admission branch directly to exclude cleanup-only xrefs.
        win = decode(wrapper)
        last = max(q for q in win if q < caller and win[q][1].startswith('j'))
        require(win[last][1] == 'jne' and int(win[last][2], 16) > caller and
                win[caller+5][1] == 'jmp' and
                all(win[q][1] != 'call' for q in win if last < q < caller), 'admission exit')
        require(handler not in edges.values(), 'unexpected direct edge')
        code, rel = build(copy == 'recording')
        require((code, rel) == build(copy == 'recording'), 'repeat build')
        expected = placed(code, guard, handler, rel)
        observed = body(guard)
        compare(expected, observed)
        diff = [i for i, (a, b) in enumerate(zip(code, observed)) if a != b]
        if copy == 'timed':
            candidate = dict(start=guard, end=guard + len(code), target='node115',
                             target_sha256=SHA, target_body_sha256=sha(observed),
                             source_body_sha256=sha(code), relocations=[rel],
                             predicted_destination=handler, witness=site)
            require(bytes.fromhex((HERE / 'rebuilt.hex').read_text()) == code, 'compiler excerpt')
            require(json.loads((HERE / 'records.json').read_text(), object_pairs_hook=_strict_object_pairs_219_0004) == candidate, 'candidate')
        print(f'{copy} tables={routers[0][1]:#x},{t:#x} wrapper={wrapper:#x} '
              f'call={caller:#x} guard={guard:#x} inner_call={site:#x} handler={handler:#x} '
              f'raw_diff={diff} placed=129/129')
        if copy == 'timed':
            print('timed target call', observed[29:34].hex())
            print('timed source_sha256', sha(code), 'target_sha256', sha(observed))
            print('relocations', json.dumps([rel]))
            for label, corrupt in [('recording destination', placed(code, guard, 0x55774c0, rel)),
                                   ('inverted condition', bytearray(observed))]:
                if label == 'inverted condition':
                    corrupt[15] ^= 1
                try:
                    compare(expected, corrupt)
                except ValueError:
                    print('rejected', label)
                else:
                    raise ValueError('control accepted')
    require(set(leads) == LEADS and len(leads) == 18, 'leads')
    return scope


def reconcile(scope):
    mapped = {int(x['start_va'], 16) for x in rows(
        HERE.parent / 'RE-010-node115-action-dispatch-mapped-inventory/inventory.tsv')}
    catalogue = json.loads(Path('research/catalogue/byte-coverage.json').read_bytes())['windows']
    registry = json.loads(Path('research/byte-windows.json').read_bytes())
    live = registry['windows']
    for path in registry['shards']:
        live.extend(json.loads(Path(path).read_bytes())['windows'])
    for label, group in [('switches+entries+guards', scope), ('mapped', mapped), ('leads', LEADS)]:
        bodies = {a: body(a) for a in group}
        def total(subset):
            return len(subset), sum(len(bodies[a]) for a in subset)
        print(label, total(group))
        for name, data in [('catalogue', catalogue), ('registry', live)]:
            exact = {w['start']: w for w in data if w['start'] in group and w['target'] == 'node115'
                     and w['end'] == fde[w['start']][0] and w['target_body_sha256'] == sha(bodies[w['start']])}
            own = {a for a, w in exact.items() if w['component'] == 'action-dispatch' and not w.get('dependency')}
            others = set(exact) - own
            if label == 'switches+entries+guards':
                print(name, 'other credits', sorted({(w['component'], w.get('dependency') or '-')
                                                     for a, w in exact.items() if a in others}))
            print(name, 'exact', total(exact), 'dispatch nondep', total(own), 'missing', total(group - exact.keys()))
    print('outside mapped', sorted(map(hex, scope - mapped)))


if __name__ == '__main__':
    print('RE-010 #3924 node115', SHA, 'capstone', capstone.__version__, 'pyelftools', elftools.__version__)
    print(subprocess.check_output(['rustc', '+1.95.0', '-V'], text=True).strip())
    reconcile(prove())
