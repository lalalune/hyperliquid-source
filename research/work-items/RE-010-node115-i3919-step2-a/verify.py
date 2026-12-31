# SPDX-License-Identifier: MIT
"""RE-010 #3919. Rust source to complete #115 question collector, offline."""
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

import capstone
from elftools.elf.elffile import ELFFile

sys.path.insert(0, 'tools')
import unwind_compare_115 as u
from byte_progress import compare
from inventory import BASE, HERE, PC
import behavior

if not __debug__:
    raise SystemExit('Assertions are required')
RUN = Path(sys.argv[1])
TARGET = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
NODE = Path('artifacts/node/115/hl-node')
PACKET = HERE.relative_to(Path.cwd()).as_posix()
CS = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
CS.detail = True


def digest(data):
    return sha256(data).hexdigest()


def write(file, data):
    (RUN / file).write_text(json.dumps(data, indent=2, default=bytes.hex, sort_keys=True) + '\n')


class Image(u.Image):
    # x86_115 only needs file-backed .text and the explicitly modeled slots.
    def offset(self, va):
        return self._offset('.text', va)

    @property
    def blob(self):
        return self.data


def decode(data, at):
    rows = list(CS.disasm(data, at))
    assert sum(i.size for i in rows) == len(data)
    return {i.address: i for i in rows}


def witness(owner, site, dest):
    fde = image.fdes[owner]
    body = image.body(owner, fde['end'] - owner)
    ins = decode(body, owner)[site]
    if ins.bytes[0] == 232:
        assert ins.mnemonic == 'call' and ins.operands[0].imm == dest
    else:
        assert ins.operands[-1].mem.base == capstone.x86.X86_REG_RIP
        assert site + ins.size + ins.disp == dest
    return dict(frame=fde, sha256=digest(body), instruction=site, raw=bytes(ins.bytes),
                destination=dest, text=ins.mnemonic + ' ' + ins.op_str)


def symbols(variant):
    functions = {}
    hashes = {}
    a, b = (RUN / name / variant for name in ('a', 'b'))
    files = sorted(p.name for p in a.glob('*.o'))
    assert files == sorted(p.name for p in b.glob('*.o')) and files
    for fn in files:
        data = (a / fn).read_bytes()
        assert data == (b / fn).read_bytes()
        hashes[fn] = digest(data)
        obj = u.Object(data)
        for names, sec, off, size in obj.functions():
            for name in names:
                assert name not in functions
                functions[name] = (obj, sec, off, size, fn)
    return functions, hashes


def read_func(functions, symbol):
    obj, sec, off, size, fn = functions[symbol]
    body = obj.section(sec)
    assert off == 0 and size == len(body)
    fields = []
    for pos, (kind, sym, add) in sorted(obj.relocations(sec).items()):
        assert add == -4 and body[pos:pos+4] == bytes(4) and kind in (4, 9)
        fields.append(dict(offset=pos, width=4, kind=kind, symbol=obj.symbol(sym),
                           index=sym, addend=add))
    return dict(symbol=symbol, object=fn, section=obj.section_name(sec), bytes=size,
                raw=body, sha256=digest(body), relocations=fields, unwind=obj.frame(sec, off))


def collector(functions):
    name, = [k for k in functions if 'SpecFromIterNested' in k and '9from_iter' in k]
    wrapper, = [k for k in functions if '12collect_rows' in k]
    caller = read_func(functions, wrapper)
    edge, = caller['relocations']
    assert edge['symbol'] == name and edge['kind'] == 4
    return read_func(functions, name), caller


def matching_fdes(row):
    # Keep all competing layouts, ignoring only real object relocation fields.
    n = row['bytes']
    fields = {i for r in row['relocations'] for i in range(r['offset'], r['offset']+4)}
    fixed = [(i, b) for i, b in enumerate(row['raw']) if i not in fields]
    hits = []
    for pc, fde in image.fdes.items():
        if fde['end']-pc == n and pc >= image.secs['.text']['address']:
            target = image.body(pc, n)
            if all(target[i] == b for i, b in fixed):
                hits.append(pc)
    return hits


def place(body, at, fields):
    result = bytearray(body)
    for f in fields:
        pos = f['offset']
        struct.pack_into('<i', result, pos, f['destination'] + f['addend'] - (at+pos))
    return bytes(result)


def bind(row, at, roles):
    fde = image.fdes[at]
    assert fde['end'] == at + row['bytes']
    assert not u.differences(row['unwind'], image.frame(at))
    code = decode(row['raw'], at)
    fields = row['relocations']
    assert len(roles) == len(fields)
    for r, role in zip(fields, roles, strict=True):
        assert r['symbol'] == names[role]
        pos = r['offset']
        r['role'], r['destination'] = role, addresses[role]
        if role in slots:
            assert r['kind'] == 9
            ins, = [i for i in code.values() if i.disp_offset and i.address+i.disp_offset == at+pos]
            assert ins.disp_size == 4 and ins.operands[-1].mem.base == capstone.x86.X86_REG_RIP
        else:
            assert r['kind'] == 4 and code[at+pos-1].bytes[0] == 232
    body = row['raw']
    linked = place(body, at, fields)
    target = image.body(at, row['bytes'])
    metrics = compare(body, target, fields)
    assert metrics['relocation_qualified'] and linked == target, (hex(at), metrics)
    row.update(fde=fde, metrics=metrics, target=target, placed=linked,
               placed_sha256=digest(linked), placed_equal=len(linked),
               target_unwind=image.frame(at), matching_starts=matching_fdes(row))
    print(hex(at), 'raw', metrics['raw_equal_bytes'], 'fixed', metrics['non_relocation_bytes'],
          'placed', len(linked), '/', len(target), 'compatible FDEs', len(row['matching_starts']))


def controls(row):
    fields = row['relocations']
    target, raw = row['target'], row['raw']
    assert target == place(raw, PC, fields)
    for i in range(len(raw)*8):
        mutant = bytearray(raw)
        mutant[i//8] ^= 1 << (i%8)
        # Even overwritten bytes must be zero in the compiler inputs.
        assert any(mutant[f['offset']:f['offset']+4] != bytes(4) for f in fields) or \
               place(mutant, PC, fields) != target
    for i, f in enumerate(fields):
        assert place(raw, PC, fields[:i]+fields[i+1:]) != target
        for key, value in [('addend', -3), ('destination', fields[(i+1) % len(fields)]['destination'])]:
            if value == f[key]:
                value = addresses['malloc']
            altered = fields[:i]+[dict(f, **{key:value})]+fields[i+1:]
            assert place(raw, PC, altered) != target
    for short in (raw[1:], raw[:-1]):
        try:
            compare(short, target, fields)
        except ValueError:
            continue
        raise AssertionError('truncated body accepted')
    alternatives = []
    for role in ('vec_drop', 'reserve'):
        for addr in helpers[role]['matching_starts']:
            if addr != addresses[role]:
                bad = [dict(f, destination=addr) if f['role'] == role else f for f in fields]
                assert place(raw, PC, bad) != target
                alternatives.append(addr)
    return dict(single_bit_changes=len(raw)*8, omissions=len(fields), addend_changes=len(fields),
                redirects=len(fields), truncations=2, alternate_layouts=alternatives)


image_bytes = NODE.read_bytes()
assert digest(image_bytes) == TARGET
image = Image(image_bytes, u.TARGET_NAMES)
print('authenticated', TARGET, 'capstone', capstone.__version__)
old_funcs, old_hashes = symbols('default')
new_funcs, hashes = symbols('selected')
before, old_wrapper = collector(old_funcs)
after, wrapper = collector(new_funcs)
assert (before['bytes'], after['bytes']) == (496, 696)
assert any('4fold' in f['symbol'] for f in before['relocations'])
print('Default 496 vs 696 unequal, no aligned credit. Two identical object sets per profile.')

# Check peer calls and the independently registered helper extents. Vec drop
# address is an observed choice among several congruent implementations.
addresses = dict(error=0x64df498, malloc=0x64df480, free=0x64df4a0, reserve=0x5963a10,
                 chain_drop=0x5b1f550, vec_drop=0x5b0fd50, resume=0x63f0a50, grow=0x5963650,
                 rallocx=0x64df580, realloc=0x64df588, mallocx=0x64df590)
slots = dict(error=0x141e264, malloc=0x6355830, free=0x635de30, rallocx=0x635a790,
             realloc=0x635a7a0, mallocx=0x63577f0)
for role, callee in slots.items():
    assert image.slots[addresses[role]] == hex(callee)
with NODE.open('rb') as stream:
    elf = ELFFile(stream)
    plt = elf.get_section_by_name('.plt')
    jump = next(CS.disasm(plt.data()[addresses['resume']-plt['sh_addr']:], addresses['resume']))
    assert jump.mnemonic == 'jmp' and jump.address+jump.size+jump.disp == 0x64ee178
    entry, = [r for r in elf.get_section_by_name('.rela.plt').iter_relocations()
              if r['r_offset'] == 0x64ee178]
    assert entry['r_info_type'] == 7 and entry['r_addend'] == 0
    assert elf.get_section_by_name('.dynsym').get_symbol(entry['r_info_sym']).name == '_Unwind_Resume'

witnesses = [witness(0x5b82f50, site, addresses[key]) for site, key in
             [(0x5b82f84, 'error'), (0x5b82f9a, 'malloc'), (0x5b83128, 'reserve'),
              (0x5b8318b, 'resume')]]
witnesses.append(witness(0x5b820b0, 0x5b822b6, addresses['free']))
for start, site, follow in [(0x55d46f0, 0x55d513e, 0x55d4420), (0x55d5540, 0x55d5f8e, 0x55d4150)]:
    assert image.fdes[start]['end'] == start+3658
    witnesses += [witness(start, site, PC), witness(start, start+0xb07, follow)]

names = dict(error='_RNvNtCslNYArtu3iFV_5alloc7raw_vec12handle_error', resume='_Unwind_Resume')
for role in ('malloc', 'rallocx', 'realloc', 'mallocx', 'free'):
    names[role] = '_rjem_' + ('sdallocx' if role == 'free' else role)
helpers = {}
for role, label in [('reserve', '21do_reserve_and_handle'), ('grow', '11finish_grow'),
                    ('vec_drop', 'drop_in_place$LT$alloc..vec..Vec'),
                    ('chain_drop', 'drop_in_place$LT$core..iter..adapters..chain..Chain')]:
    names[role], = [k for k in new_funcs if label in k]
    helpers[role] = read_func(new_funcs, names[role])
for key, roles in [('grow', ['rallocx', 'realloc', 'mallocx', 'malloc']),
                   ('reserve', ['error', 'grow', 'error']), ('vec_drop', ['free']*2),
                   ('chain_drop', ['free']*3)]:
    bind(helpers[key], addresses[key], roles)
bind(after, PC, ['error', 'malloc', 'free', 'free', 'reserve', 'chain_drop',
                 'vec_drop', 'resume', 'chain_drop', 'resume'])
assert after['matching_starts'] == [PC]
assert helpers['chain_drop']['matching_starts'] == [addresses['chain_drop']]
checks = controls(after)
print('controls', {k: len(v) if isinstance(v,list) else v for k,v in checks.items()})
behavior_results = behavior.compare(image, RUN / 'model')
write('records.json', dict(base=BASE, target_sha256=TARGET, selected=after, default=before,
                           inputs=hashes, default_inputs=old_hashes, wrapper=wrapper,
                           default_wrapper=old_wrapper, helpers=helpers, slots=slots,
                           addresses=addresses, witnesses=witnesses, controls=checks,
                           behavior=behavior_results))
for kind in ('raw', 'placed'):
    (RUN / (kind+'.hex')).write_text(after[kind].hex()+'\n')
evidence = PACKET + '/records.json'
candidate = dict(id='node115-i3919-collect-settlement-5b82340', component='exchange',
                 dependency='rust-alloc', target='node115', start=PC, end=PC+696,
                 label='Vec::from_iter over question losers chained with a single winner (0x5b82340)',
                 source_kind='sysroot-crate rebuild', evidence=evidence,
                 target_body_sha256=digest(after['target']),
                 boundary_basis='Full #115 FDE and Rust 1.95.0 STT_FUNC. Unwind and ten RELAs checked. Vector drop placement observed.',
                 source=dict(path=PACKET+'/raw.hex', encoding='hex', offset=0, length=696,
                             body_sha256=after['sha256']),
                 relocations=dict(path=evidence, pointer=['selected', 'relocations']))
write('candidate.json', dict(schema_version=1, windows=[candidate]))
