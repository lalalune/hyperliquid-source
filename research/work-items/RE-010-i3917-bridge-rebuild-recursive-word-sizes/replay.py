#!/usr/bin/env python3
"""Static target inspection and authored Rust execution only; no captured execution."""
import hashlib, io, json, random, struct, subprocess, sys
from pathlib import Path
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import FDE
from elftools.elf.relocation import RelocationSection

ROOT = Path(__file__).resolve().parents[3]
PACKET = Path(__file__).resolve().parent
WORK = ROOT / 'work/worker32-round5/recursive-sizes'
SOURCE = Path('src/node115-bridge-request-abi/src/word_layout.rs')
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
BOUNDS = {0x169e650: 0x7a, 0x169e6d0: 0xf0, 0x169e1d0: 0x172, 0x169e350: 0x24b, 0x169dcc0: 0x19b}
sha = lambda b: hashlib.sha256(b).hexdigest()
def run(args, **kw):
    return subprocess.run(args, cwd=ROOT, check=True, text=True, capture_output=True, **kw).stdout

def read_va(elf, address, size):
    for seg in elf.iter_segments():
        if seg['p_type'] == 'PT_LOAD' and seg['p_vaddr'] <= address and address + size <= seg['p_vaddr'] + seg['p_filesz']:
            offset = address - seg['p_vaddr']
            return seg.data()[offset:offset+size]
    raise AssertionError(('unmapped', hex(address), size))

def inspect_target(blob):
    assert sha(blob) == DIGEST, 'wrong target digest'
    elf = ELFFile(io.BytesIO(blob))
    fdes = {d['initial_location']: d['address_range'] for d in elf.get_dwarf_info().EH_CFI_entries() if isinstance(d, FDE)}
    relocs = {}
    for section in elf.iter_sections():
        if isinstance(section, RelocationSection):
            symbols = elf.get_section(section['sh_link'])
            for rel in section.iter_relocations():
                relocs[rel['r_offset']] = {'type': rel['r_info_type'], 'addend': rel.entry.get('r_addend'), 'symbol': symbols.get_symbol(rel['r_info_sym']).name}
    cs = Cs(CS_ARCH_X86, CS_MODE_64); cs.detail = True
    bodies, observations = {}, []
    for start, size in BOUNDS.items():
        assert fdes[start] == size
        body = read_va(elf, start, size)
        instructions = list(cs.disasm(body, start))
        assert sum(i.size for i in instructions) == size
        edges, refs = [], []
        for i in instructions:
            if i.mnemonic.startswith('j') or i.mnemonic == 'call':
                edges.append([hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str])
            # Every RIP-relative operand, including panic locations and GOT calls.
            for op in i.operands:
                if op.type == 3 and i.reg_name(op.mem.base) == 'rip':
                    destination = i.address + i.size + op.mem.disp
                    entry = {'site': hex(i.address), 'bytes': i.bytes.hex(), 'destination': hex(destination)}
                    if destination in relocs:
                        entry['relocation'] = relocs[destination]
                        callee = relocs[destination]['addend']
                        if callee in fdes:
                            entry['callee_fde'] = [hex(callee), fdes[callee]]
                            entry['callee_sha256'] = sha(read_va(elf, callee, fdes[callee]))
                    refs.append(entry)
            if start in (0x169e650, 0x169e6d0):
                observations.append(f'{i.address:08x}  {i.bytes.hex():30} {i.mnemonic} {i.op_str}'.rstrip())
        bodies[hex(start)] = {'length': size, 'sha256': sha(body), 'instruction_count': len(instructions), 'control_flow': edges, 'rip_references': refs}
    table = read_va(elf, 0x47b784, 20)
    destinations = [0x47b784 + value for value in struct.unpack('<5i', table)]
    assert destinations == [0x169e78c, 0x169e78c, 0x169e6eb, 0x169e747, 0x169e702]
    return elf, {'bodies': bodies, 'tail_table': {'address': '0x47b784', 'hex': table.hex(), 'destinations': list(map(hex, destinations))}}, '\n'.join(observations) + '\n'

def object_records(path, elf_target):
    with path.open('rb') as stream:
        elf = ELFFile(stream)
        records = {}
        for symbol in elf.get_section_by_name('.symtab').iter_symbols():
            method = next((m for m in ('head_bytes', 'tail_bytes') if m in symbol.name), None)
            if method is None or symbol['st_info']['type'] != 'STT_FUNC': continue
            index = symbol['st_shndx']; section = elf.get_section(index)
            offset = symbol['st_value']; size = symbol['st_size']
            body = section.data()[offset:offset+size]
            relocations = []
            for reloc_section in elf.iter_sections():
                if not isinstance(reloc_section, RelocationSection) or reloc_section['sh_info'] != index: continue
                symbols = elf.get_section(reloc_section['sh_link'])
                for reloc in reloc_section.iter_relocations():
                    if not offset <= reloc['r_offset'] < offset+size: continue
                    target = symbols.get_symbol(reloc['r_info_sym'])
                    row = {'offset': reloc['r_offset']-offset, 'type': reloc['r_info_type'], 'symbol': target.name, 'addend': reloc['r_addend']}
                    if isinstance(target['st_shndx'], int):
                        data_section = elf.get_section(target['st_shndx'])
                        row.update(section=data_section.name, section_size=data_section['sh_size'], section_sha256=sha(data_section.data()))
                    relocations.append(row)
            original_start = 0x169e650 if method == 'head_bytes' else 0x169e6d0
            original = read_va(elf_target, original_start, BOUNDS[original_start])
            records[method] = {'symbol': symbol.name, 'length': size, 'sha256': sha(body), 'hex': body.hex(), 'relocations': relocations,
                               'target_length': len(original), 'comparison': 'extent-mismatch' if len(body) != len(original) else 'equal-extent', 'raw_equal': body == original, 'normalization_masks': []}
        assert set(records) == {'head_bytes', 'tail_bytes'}
        return records

LIMIT = (1 << 32) - 1
def add(a, b):
    if a + b > LIMIT: raise OverflowError
    return a + b
def head(node):
    tag, value = node
    if tag == 's':
        if value > LIMIT // 32: raise OverflowError
        return value * 32
    if tag == 'g':
        total = 0
        for child in value: total = add(total, head(child))
        return total
    return 32

def tail(node):
    tag, value = node
    if tag in ('s', 'g'): return 0
    if tag == 'd':
        if value > LIMIT // 32: raise OverflowError
        return value * 32
    total = 32 if tag == 'a' else 0
    for child in value:
        total = add(total, head(child))
        total = add(total, tail(child))
    return total

def encode(node):
    kind, val = node
    if kind in ('s', 'd'): return f'{kind} {val}'
    return f'{kind} {len(val)} ' + ' '.join(map(encode, val))

def expected(node):
    output = []
    for fn in (head, tail):
        try: output.append(str(fn(node)))
        except OverflowError: output.append('overflow')
    return ' '.join(output)

def fixtures():
    boundaries = [0, 1, 2, 31, 32, 33, (1<<27)-2, (1<<27)-1, 1<<27, (1<<27)+1, LIMIT]
    leaves = [(kind, n) for kind in ('s', 'd') for n in boundaries]
    cases = leaves[:]
    for kind in ('g', 't', 'a'):
        cases.append((kind, []))
        cases += [(kind, [leaf]) for leaf in leaves]
        cases += [(kind, [a,b]) for a in leaves for b in leaves]
    rng = random.Random(3917115)
    def tree(depth):
        if not depth or rng.randrange(3) == 0: return rng.choice(leaves)
        return (rng.choice(('g', 't', 'a')), [tree(depth-1) for _ in range(rng.randrange(5))])
    cases += [tree(4) for _ in range(3000)]
    # Target tag-5 dimensions: dynamic label occupies two words; four static words.
    cases += [('t', [('d',2)] + [('s',1)]*4), ('a', []), ('g', [('d',LIMIT)]), ('t', [('g',[('s',LIMIT)])])]
    return cases

def main():
    record = sys.argv[1:] == ['--record']
    assert not sys.argv[1:] or record
    WORK.mkdir(parents=True, exist_ok=True)
    blob = (ROOT/'artifacts/node/115/hl-node').read_bytes()
    target_elf, target, asm = inspect_target(blob)
    retained = None if record else json.loads((PACKET/'records.json').read_text(encoding="utf-8"))
    if retained: assert target == retained['target']
    objects = []
    for n in (1,2):
        obj = WORK/f'build{n}.o'
        run(['rustc', '+1.95.0', '--edition=2021', '--crate-type=lib', '--crate-name', 'bridge_word_sizes', '--emit=obj', '-C', 'opt-level=3', '-C', 'overflow-checks=yes', '-C', 'codegen-units=1', str(SOURCE), '-o', str(obj)])
        objects.append(object_records(obj, target_elf))
    assert objects[0] == objects[1]
    assert (WORK/'build1.o').read_bytes() == (WORK/'build2.o').read_bytes()
    if retained: assert objects[0] == retained['compiler']
    driver = WORK/'driver'
    run(['rustc', '+1.95.0', '--edition=2021', '-C', 'opt-level=3', '-C', 'overflow-checks=yes', str(PACKET.relative_to(ROOT)/'driver.rs'), '-o', str(driver)])
    cases = fixtures()
    actual = run([str(driver)], input='\n'.join(map(encode,cases))+'\n').splitlines()
    assert len(actual) == len(cases)
    for n, (node, result) in enumerate(zip(cases,actual)):
        assert result == expected(node), (n, node, result, expected(node))
    # Byte commitments reject each changed instruction and all table entries.
    negative = 0
    cs = Cs(CS_ARCH_X86, CS_MODE_64)
    for address in (0x169e650, 0x169e6d0):
        original = read_va(target_elf,address,BOUNDS[address])
        for ins in cs.disasm(original,address):
            changed = bytearray(original); changed[ins.address-address] ^= 1
            assert sha(changed) != target['bodies'][hex(address)]['sha256']; negative += 1
        assert sha(original[:-1]) != target['bodies'][hex(address)]['sha256']; negative += 1
    table = bytes.fromhex(target['tail_table']['hex'])
    for n in range(5):
        changed = bytearray(table); changed[n*4] ^= 1
        assert list(struct.unpack('<5i', changed)) != list(struct.unpack('<5i', table)); negative += 1
    assert sha(blob[:-1]) != DIGEST; negative += 1
    # Recompile deliberately wrong authored helpers; the same independent
    # fixtures must reject each semantic mutation. Never modify tracked source.
    original_source = (ROOT/SOURCE).read_text(encoding="utf-8")
    driver_source = (PACKET/'driver.rs').read_text(encoding="utf-8")
    mutations = [
        ('array_length', '(children, 32u32)', '(children, 0u32)'),
        ('static_tail', '=> return 0,', '=> return 32,'),
        ('word_stride', 'checked_mul(32)', 'checked_mul(31)'),
        ('dynamic_head', 'Self::Array(_) => 32,', 'Self::Array(_) => 64,'),
    ]
    for name, before, after in mutations:
        assert before in original_source
        mutant = WORK/(name+'.rs')
        mutant.write_text(original_source.replace(before,after), encoding="utf-8")
        harness = WORK/(name+'_driver.rs')
        lines = driver_source.splitlines()
        lines[0] = '#[path = '+json.dumps(str(mutant))+']'
        harness.write_text('\n'.join(lines)+'\n', encoding="utf-8")
        executable = WORK/(name+'_driver')
        run(['rustc','+1.95.0','--edition=2021','-C','opt-level=3',str(harness),'-o',str(executable)])
        wrong = run([str(executable)],input='\n'.join(map(encode,cases))+'\n').splitlines()
        assert wrong != actual, ('undetected source mutation',name)
    result = {'semantic_mutations_rejected':len(mutations), 'target_sha256': DIGEST, 'target': target, 'compiler': objects[0], 'source_sha256': sha((ROOT/SOURCE).read_bytes()), 'rustc': run(['rustc','+1.95.0','-Vv']).strip(), 'fixture_count': len(cases), 'overflow_results': sum('overflow' in x for x in actual), 'negative_static_controls': negative, 'object_sha256':sha((WORK/'build1.o').read_bytes())}
    if record:
        (PACKET/'records.json').write_text(json.dumps(result,indent=2)+'\n', encoding="utf-8")
        (PACKET/'observations.asm').write_text(asm, encoding="utf-8")
    else:
        assert result == retained
        assert (PACKET/'observations.asm').read_text(encoding="utf-8") == asm
    print(json.dumps({k:result[k] for k in ('fixture_count','overflow_results','negative_static_controls','object_sha256')},sort_keys=True))
    for method, r in objects[0].items(): print(f"{method}: two identical builds, {r['length']} source / {r['target_length']} target bytes, {r['comparison']}; {len(r['relocations'])} unapplied relocations")
    print('PASS: target digest/FDEs/CFG/table/call bindings; authored Rust fixtures; no captured execution')
if __name__ == '__main__': main()
