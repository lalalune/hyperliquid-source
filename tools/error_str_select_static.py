#!/usr/bin/env python3
"""RE-001: node115 two-variant error-string selector @ 0x14cad10, static only.

The leaf at 0x14cad10 reads one discriminant byte through RDI and returns a
`&'static str` fat pointer (RAX=data, RDX=length) selecting between two rodata
messages. The length is produced by the branchless arithmetic `3*(b^1)+14`
(b==0 -> 17, b==1 -> 14) and the data pointer by a CMOVNE between two
RIP-relative LEAs. Its address is taken exactly once, as a RELATIVE relocation
into a .data.rel.ro dispatch table, so this is an observed method-slot leaf;
no original Rust type, trait or error enum identity is claimed here.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import tempfile
from artifacts import ROOT
from elf_index import sections
from fde_extents import fde_extents
from foundation_millis import decode_export

TARGET = ROOT / 'artifacts/node/115/hl-node'
PACKET = ROOT / 'research/work-items/RE-001-node115-error-str-select'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
SPEC_SHA = '3742e2a24c90ebf36529968d08274b7f155e6335819a3d25c0796b7e4b4f8b45'


def specification():
    raw = (PACKET / 'spec.json').read_bytes()
    if hashlib.sha256(raw).hexdigest() != SPEC_SHA:
        raise ValueError('error-str-select specification changed')
    return json.loads(raw)


def _exact_section(data, secs, name, typ, flags_mask):
    """The one named section of the expected type/flags, in file.

    A duplicated, wrong-type, non-alloc or truncated section must
    refuse instead of letting first-match order or a short slice
    decide which bytes the census reads.
    """
    # Validate every row with .get() first: a row missing a
    # field must refuse as ValueError, not escape as KeyError.
    for row in secs:
        if type(row.get('name')) is not str:
            raise ValueError('section name is not a string')
        for field in ('type', 'flags', 'address', 'offset', 'size'):
            if type(row.get(field)) is not int:
                raise ValueError(f"section {field} is not an exact int")
    rows = [sec for sec in secs if sec['name'] == name]
    if len(rows) != 1:
        raise ValueError(f'expected exactly one {name}, found {len(rows)}')
    sec = rows[0]
    if sec['type'] != typ or sec['flags'] & flags_mask != flags_mask:
        raise ValueError(f'{name} has unexpected type/flags')
    if sec['address'] < 0 or sec['size'] < 0 or sec['offset'] < 0 \
            or sec['offset'] + sec['size'] > len(data):
        raise ValueError(f'{name} runs outside the file')
    return sec


def _relocations(data, secs=None):
    secs = sections(data) if secs is None else secs
    # Validate every row before any comparison decides which
    # rows the census reads: a malformed row (e.g. type "4")
    # must refuse as ValueError, not be silently skipped while
    # a duplicate binding hides in it.
    for sec in secs:
        if type(sec.get('name')) is not str:
            raise ValueError('section name is not a string')
        for field in ('type', 'flags', 'address', 'offset', 'size'):
            if type(sec.get(field)) is not int:
                raise ValueError(f"section {field} is not an exact int")
    # An alloc SHT_REL section carries runtime slot bindings
    # this RELA census would silently miss, so a duplicated
    # slot could hide there. Non-alloc debug relocation
    # sections (.rel.debug_*) bind no runtime slots: ignore.
    if any(sec['type'] == 9 and sec['flags'] & 0x2 for sec in secs):
        raise ValueError('unexpected SHT_REL section')
    sec = _exact_section(data, secs, '.rela.dyn', 4, 0x2)
    if sec['size'] % 24:
        raise ValueError(
            '.rela.dyn size is not a whole number of entries')
    out = {}
    for address, info, addend in struct.iter_unpack(
            '<QQq', data[sec['offset']:sec['offset'] + sec['size']]):
        if address in out:
            raise ValueError(f'duplicate relocation slot {address:#x}')
        out[address] = (info, addend)
    # Any other SHT_RELA section (e.g. .rela.plt) can carry a
    # second binding for a slot this census checks, so fold its
    # slots into the duplicate check instead of ignoring it.
    # The returned census stays the .rela.dyn bindings only.
    seen = set(out)
    for other in secs:
        # Only alloc SHT_RELA sections can carry a second
        # runtime binding; non-alloc .rela.debug_* sections
        # relocate debug data and are ignored.
        if other is sec or other['type'] != 4 or not other['flags'] & 0x2:
            continue
        _exact_section(data, [other], other['name'], 4, 0x2)
        if other['size'] % 24:
            raise ValueError(
                f"{other['name']} size is not a whole number of entries")
        for address, info, addend in struct.iter_unpack(
                '<QQq',
                data[other['offset']:other['offset'] + other['size']]):
            if address in seen:
                raise ValueError(
                    f'duplicate relocation slot {address:#x}')
            seen.add(address)
    return out


def _alloc_rela_entries(data, secs=None):
    """Every alloc SHT_RELA entry, .rela.dyn and others alike.

    A matching binding at a different slot in e.g. .rela.plt
    must count toward a uniqueness census, not stay invisible
    because only the .rela.dyn dict was returned.
    """
    secs = sections(data) if secs is None else secs
    _relocations(data, secs)  # validation + duplicate slots
    entries = []
    for sec in secs:
        if sec['type'] == 4 and sec['flags'] & 0x2:
            entries.extend(struct.iter_unpack(
                '<QQq', data[sec['offset']:sec['offset'] + sec['size']]))
    return entries


def _mapped_section(data, secs, va, n):
    """The one alloc file-backed section mapping [va, va+n)."""
    if type(va) is not int or type(n) is not int or va < 0 or n < 0:
        raise ValueError('mapping span is not an exact non-negative span')
    # Validate every row before any comparison, and decide
    # uniqueness among alloc file-backed sections only: a
    # non-alloc overlap must not block the alloc mapping, and a
    # malformed row must refuse as ValueError, not TypeError.
    for s in secs:
        if type(s.get('name')) is not str:
            raise ValueError('section name is not a string')
        for field in ('type', 'flags', 'address', 'offset', 'size'):
            if type(s.get(field)) is not int:
                raise ValueError(f"section {field} is not an exact int")
    matches = [s for s in secs if s['type'] != 8 and s['flags'] & 0x2
               and s['address'] <= va
               and va + n <= s['address'] + s['size']]
    if len(matches) != 1:
        raise ValueError('expected one file-backed mapping')
    sec = matches[0]
    if sec['address'] < 0 or sec['size'] < 0 or sec['offset'] < 0 \
            or sec['offset'] + sec['size'] > len(data):
        raise ValueError('mapping section runs outside the file')
    return sec


def read(data, va, n):
    s = _mapped_section(data, sections(data), va, n)
    off = s['offset'] + va - s['address']
    raw = bytes(data[off:off + n])
    if len(raw) != n:
        raise ValueError('mapping runs outside the file')
    return off, raw


def model(spec, discriminant):
    """Independently authored relation for the leaf's observed normal returns.

    Returns (data_pointer, length) exactly as the native body computes them for
    the discriminant byte in RDI. Faithful only for the boolean inputs {0,1};
    the formula is reported for other bytes without asserting the caller ever
    supplies them.
    """
    if not 0 <= discriminant <= 0xff:
        raise ValueError('discriminant is a single byte')
    p = spec['parameters']
    length = p['length_factor'] * (discriminant ^ p['xor_immediate']) + p['length_base']
    pointer = p['zero_pointer'] if discriminant == 0 else p['nonzero_pointer']
    return pointer, length


def analyze(data):
    spec = specification()
    owner = spec['owner']
    a, b = owner['start'], owner['end']
    p = spec['parameters']

    # 1. Exact body bytes and digest over the complete FDE extent.
    off, body = read(data, a, b - a)
    if body.hex() != owner['bytes_hex'] or hashlib.sha256(body).hexdigest() != owner['body_sha256']:
        raise ValueError('error-str-select body bytes changed')
    if off != owner['file_offset']:
        raise ValueError('error-str-select file offset changed')

    # 2. The arithmetic/select opcodes that carry the semantics.
    for site, raw in spec['opcodes'].items():
        expect = bytes.fromhex(raw)
        if read(data, int(site), len(expect))[1] != expect:
            raise ValueError(f'error-str-select opcode changed at {int(site):#x}')

    # 3. RIP-relative LEAs resolve to the two rodata message starts.
    for site, target in owner['rip_bindings'].items():
        site = int(site)
        code = read(data, site, 7)[1]
        if code[:3] not in (b'\x48\x8d\x35', b'\x48\x8d\x05'):
            raise ValueError('error-str-select LEA prefix changed')
        if site + 7 + struct.unpack_from('<i', code, 3)[0] != target:
            raise ValueError('error-str-select LEA target changed')

    # 4. The selected rodata strings themselves.
    strings = {}
    for addr, row in spec['strings'].items():
        got = read(data, int(addr), row['length'])[1]
        if got.hex() != row['bytes_hex']:
            raise ValueError('error-str-select rodata message changed')
        strings[addr] = got.decode('ascii')

    # 5. The single RELATIVE relocation that publishes the address.
    slot = spec['vtable_slot']
    # Exactly one slot may publish this leaf: a second matching
    # binding (in .rela.dyn or hidden in another RELA section)
    # refuses instead of last-wins deciding the dispatch slot.
    matches = [rva for rva, info, add in _alloc_rela_entries(data)
               if add == a and (info & 0xffffffff) == slot['reloc_info']]
    found = matches[0] if len(matches) == 1 else None
    if found != slot['address']:
        raise ValueError('error-str-select vtable relocation changed')

    # 6. FDE/CIE extents and raw bytes.
    _, fs, _ = fde_extents(data)
    frames = {(f['start'], f['end']): f for f in fs}
    if (a, b) not in frames:
        raise ValueError('error-str-select FDE extent changed')
    frame = frames[a, b]
    raw = {}
    for kind in ('fde', 'cie'):
        va = frame[kind]
        n = struct.unpack('<I', read(data, va, 4)[1])[0] + 4
        got = read(data, va, n)[1]
        if got.hex() != owner[f'{kind}_bytes_hex']:
            raise ValueError(f'error-str-select {kind} bytes changed')
        raw[kind] = {'va': hex(va), 'bytes_hex': got.hex()}

    # 7. The branchless length/pointer relation, enumerated for the boolean domain.
    examples = []
    for disc in (0, 1):
        pointer, length = model(spec, disc)
        examples.append({'discriminant': disc, 'data_pointer': hex(pointer),
                         'length': length, 'text': strings[str(pointer)]})
    if examples[0] != {'discriminant': 0, 'data_pointer': hex(p['zero_pointer']),
                       'length': 17, 'text': 'invalid character'}:
        raise ValueError('error-str-select discriminant-0 relation changed')
    if examples[1] != {'discriminant': 1, 'data_pointer': hex(p['nonzero_pointer']),
                       'length': 14, 'text': 'invalid length'}:
        raise ValueError('error-str-select discriminant-1 relation changed')

    return {
        'target_sha256': SHA,
        'spec_sha256': SPEC_SHA,
        'owner': {'start': hex(a), 'end': hex(b), 'bytes': b - a,
                  'instructions': owner['instructions'], 'file_offset': hex(off),
                  'body_sha256': owner['body_sha256'], 'frames': raw},
        'vtable_slot': hex(slot['address']),
        'relation': 'data = (b==0)? &"invalid character" : &"invalid length"; len = 3*(b^1)+14',
        'examples': examples,
        'captured_code_executed': False,
        'limits': ('One selected two-variant error-string leaf and its single dispatch-table '
                   'slot. The owning trait/error type, the dispatch table as a whole, all '
                   'callers, non-boolean discriminant inputs, Rust reconstruction and every '
                   'component gate remain unproved. No captured execution.'),
    }


def generate(binary, output):
    data = binary.read_bytes()
    if len(data) != 105896032 or hashlib.sha256(data).hexdigest() != SHA:
        raise ValueError('expected pinned node115')
    report = analyze(data)
    spec = specification()
    owner = spec['owner']
    a, b = owner['start'], owner['end']
    output.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as directory:
        snapshot = Path(directory) / 'node115.elf'
        snapshot.write_bytes(data)
        frames = subprocess.check_output(['readelf', '-wf', str(snapshot)], text=True)
        rows = [l for l in frames.splitlines() if f'pc={a:016x}..{b:016x}' in l]
        if len(rows) != 1:
            raise ValueError('native error-str-select FDE disagreement')
        asm = subprocess.check_output(
            ['objdump', '-d', '-M', 'intel', '--insn-width=16',
             f'--start-address={a:#x}', f'--stop-address={b:#x}', str(snapshot)], text=True)
        ins = decode_export(asm, a, b, read(data, a, b - a)[1])
        required = {int(v) for v in owner['rip_bindings']} | {int(v) for v in spec['opcodes']}
        if len(ins) != owner['instructions'] or not required <= set(ins):
            raise ValueError('native error-str-select instruction disagreement')
        (output / f'{a:x}.objdump.txt').write_bytes(
            asm.replace(str(snapshot), '<authenticated-node115>').encode('utf-8'))
        (output / 'frames.txt').write_bytes(('\n'.join(rows) + '\n').encode('utf-8'))
    (output / 'records.json').write_bytes((json.dumps(report, indent=2) + '\n').encode('utf-8'))
    return report


if __name__ == '__main__':
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--binary', type=Path, default=TARGET)
    ap.add_argument('--output', type=Path, default=ROOT / 'work/error-str-select115')
    args = ap.parse_args()
    r = generate(args.binary, args.output)
    print(json.dumps({'owner': r['owner']['start'], 'bytes': r['owner']['bytes'],
                      'examples': len(r['examples']), 'executed': False}))
