"""RE-002 #11390. From repository root, Python 3, published Linux Rust 1.95."""
from collections import Counter, defaultdict
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
from subprocess import check_output
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

sys.path.insert(0, 'tools')
from fde_extents import eh_frame_records, uleb


def digest(b):
    return sha256(b).hexdigest()


def require(condition):
    if not condition:
        raise ValueError("unexpected input or comparison")


def command(*args):
    return check_output(args).decode().strip()


def masked(b, fields):
    out = bytearray(b)
    for offset, kind in fields:
        require(kind in (2, 4, 9, 19, 22, 23, 41, 42) and 0 <= offset <= len(b)-4)
        out[offset:offset+4] = bytes(4)
    return out


def changed(b):
    return bytes([b[0] ^ 1]) + b[1:]


def decode(buf, ins, n):
    require(buf[:2] in (b'\xff\xff', b'\xff\x9b'))
    i = 2
    if buf[1] == 155:
        delta, i = uleb(buf, i, len(buf))
        end = i + delta
        require(buf[end:end+4] == bytes(4))
        end += 4
    require(buf[i] == 1)
    size, i = uleb(buf, i+1, len(buf))
    stop = i + size
    if buf[1] == 255:
        end = stop
    require(stop <= end <= len(buf))
    rows = []
    while i < stop:
        row = []
        for _ in range(4):
            x, i = uleb(buf, i, stop)
            row.append(x)
        start, length, pad, action = row
        require(start in ins and start+length in ins.keys() | {n})
        require(pad in ins and (not action or stop+action-1 < end))
        rows.append(row)
    aligned = (end+3) & ~3
    require(aligned <= len(buf) and not any(buf[end:aligned]))
    return buf[:aligned], rows


md = Cs(CS_ARCH_X86, CS_MODE_64)
node = Path('artifacts/node/115/hl-node').read_bytes()
require(digest(node) == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301')
print('RE-002 #11390 Linux x86-64 #115', digest(node))
print(command('rustc', '-Vv'))
lib = Path(command('rustc', '--print', 'target-libdir'))
elf = ELFFile(BytesIO(node))
text = elf.get_section_by_name('.text')
table = elf.get_section_by_name('.gcc_except_table')
require(table['sh_addr'] == table['sh_offset'])
bias = text['sh_addr'] - text['sh_offset']
_, frames = eh_frame_records(node)
sizes = defaultdict(list)
addresses = set()
for f in frames:
    if f['lsda']:
        sizes[f['end']-f['start']].append(f)
        addresses.add(f['lsda'])
bounds = sorted(addresses) + [table['sh_addr'] + table['sh_size']]
limit = dict(zip(bounds, bounds[1:]))
seen = set()
stats = Counter()
for crate in ('core', 'alloc', 'std'):
    archive, = sorted(lib.glob('lib' + crate + '-*.rlib'))
    obj, = [x for x in command('ar', 't', archive).splitlines() if x.endswith('.o')]
    raw = check_output(['ar', 'p', archive, obj])
    print(archive.name, digest(archive.read_bytes()), obj, digest(raw))
    source = ELFFile(BytesIO(raw))
    sections = list(source.iter_sections())
    rel = {s['sh_info']: s for s in sections if s['sh_type'] == 'SHT_RELA'}
    syms = source.get_section_by_name('.symtab')
    eh = source.get_section_by_name('.eh_frame').data()
    refs = {r['r_offset']: r for r in source.get_section_by_name('.rela.eh_frame').iter_relocations()}
    for pos, r in refs.items():
        idx = syms.get_symbol(r['r_info_sym'])['st_shndx']
        if not isinstance(idx, int) or not sections[idx].name.startswith('.gcc_except_table'):
            continue
        stats[crate+'_inputs'] += 1
        code_ref = refs[pos-9]
        for x in (r, code_ref):
            sym = syms.get_symbol(x['r_info_sym'])
            require(x['r_info_type'] == 2 and x['r_addend'] == sym['st_value'] == 0)
        ci = syms.get_symbol(code_ref['r_info_sym'])['st_shndx']
        code = sections[ci].data()
        n = len(code)
        require(eh[pos-5:pos] == n.to_bytes(4, 'little') + b'\x04' and idx not in rel)
        fields = [(x['r_offset'], x['r_info_type']) for x in rel[ci].iter_relocations()] if ci in rel else []
        if set(k for _, k in fields) - {2, 4, 9, 19, 22, 23, 41, 42}:
            stats['unsupported'] += 1
            print("SKIP relocation", crate, pos-17, sorted(set(k for _, k in fields)))
            continue
        key = masked(code, fields)
        matches = [f for f in sizes[n] if masked(node[f['start']-bias:f['end']-bias], fields) == key]
        if len(matches) != 1:
            stats['ambiguous' if matches else 'no_code'] += 1
            print("SKIP candidates", crate, pos-17, [hex(x["start"]) for x in matches])
            continue
        f, = matches
        a, v = f['lsda'], f['start']
        src = sections[idx].data()
        dst = node[a:limit[a]]
        body = node[v-bias:v-bias+n]
        ins = {x.address: x for x in md.disasm(body, 0)}
        require(sum(x.size for x in ins.values()) == n)
        dst, rows = decode(dst, ins, n)
        require(decode(src, ins, n) == (src, rows))
        if limit[a] != a+len(dst):
            stats['extra_after_table'] += 1
        stats['sites'] += len(rows)
        stats['with_pad'] += sum(bool(x[2]) for x in rows)
        pads = {p: ins[p].bytes.hex() for _, _, p, _ in rows if p}
        calls = {o: x.bytes.hex() for o, x in ins.items() if x.mnemonic == 'call'}
        row = dict(sites=rows, pads=pads, calls=calls, next_lsda=limit[a], crate=crate, section=sections[ci].name, source_fde=pos-17,
                   frame=f, fields=fields, source_text=digest(code), target_text=digest(body),
                   raw_equal=sum(x == y for x, y in zip(code, body)), source=src.hex(),
                   target=dst.hex(), data_sha256=digest(src))
        if src != dst:
            stats['different'] += 1
            print('DIFF', json.dumps(row))
            continue
        require(a not in seen and src != changed(dst) and masked(changed(body), fields) != key)
        seen.add(a)
        stats[crate+'_equal'] += 1
        stats['bytes'] += len(src)
        print('MATCH', json.dumps(row, separators=(',', ':')))
print(dict(stats))
require(len(seen) == 38 and stats['bytes'] == 1056 and not stats['different'])
print("PASS 38 distinct raw tables, 38 data and 38 unmasked opcode mutations rejected")
