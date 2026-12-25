#!/usr/bin/env python3
"""Inventory section graphs from compiler artifacts without opening node #115."""
from collections import defaultdict
from hashlib import sha256
import io
import json
from pathlib import Path
import re
import struct
import sys

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
NAMES = ('restore_words', 'checkpoint_listing', 'checkpoint_retries', 'save_height',
         'checkpoint_scan', 'copy_evm', 'shared')


def digest(buf):
    return sha256(buf).hexdigest()


def check(ok, name):
    if not ok:
        raise ValueError(name)


def compact(name):
    return re.sub(r'\.llvm\.\d+$', '', name)


class Compiler:
    def __init__(self, paths):
        self.units, self.names = {}, defaultdict(list)
        self.symbols, self.groups = {}, defaultdict(list)
        for p in paths:
            blob = p.read_bytes()
            if blob[:4] != b'\x7fELF':
                continue
            key = p.name
            obj = ELFFile(io.BytesIO(blob))
            self.units[key] = obj
            for s in obj.get_section_by_name('.symtab').iter_symbols():
                index = s['st_shndx']
                if not isinstance(index, int) or not s.name:
                    continue
                self.names[s.name].append((key, index, s['st_value']))
                if s['st_info']['type'] != 'STT_FUNC' or s['st_value'] != 0 or not s['st_size']:
                    continue
                body = self.section((key, index)).data()
                if s['st_size'] != len(body):
                    continue
                if (key, index) not in self.symbols:
                    self.groups[digest(body)].append((key, index))
                self.symbols[key, index] = s.name

    def section(self, key):
        return self.units[key[0]].get_section(key[1])

    def edges(self, key):
        unit, index = key
        obj = self.units[unit]
        sec = self.section(key)
        rel = obj.get_section_by_name('.rela' + sec.name)
        if rel is None:
            return
        check(rel['sh_info'] == index, 'ELF relocation section')
        tab = obj.get_section(rel['sh_link'])
        for r in rel.iter_relocations():
            sym = tab.get_symbol(r['r_info_sym'])
            idx, pos = sym['st_shndx'], sym['st_value']
            child = None
            if isinstance(idx, int):
                child = (unit, idx)
            elif len(self.names[sym.name]) == 1:
                file, idx, pos = self.names[sym.name][0]
                child = (file, idx)
            label = sym.name or obj.get_section(idx).name
            edge = dict(offset=r['r_offset'], kind=r['r_info_type'], addend=r['r_addend'],
                        symbol=label, position=pos)
            yield edge, child

    def graph(self, va, key, wanted):
        cache = {}
        def visit(k, depth):
            label = str(ids[k[0]]) + ':' + str(k[1])
            if label in cache:
                return label
            sec = self.section(k)
            raw = sec.data()
            item = dict(symbol=self.symbols.get(k, sec.name), raw=raw.hex(), fields=[])
            cache[label] = item
            for field, child in self.edges(k):
                use = (k == key and field['offset'] in wanted) or (
                    k != key and child and depth > 0 and
                    ((k not in self.symbols) or (len(raw) < 180 and len(self.section(child).data()) < 1900)))
                if use and child:
                    field['child'] = visit(child, depth - 1)
                item['fields'].append(field)
            return label
        ids = {name: i for i, name in enumerate(sorted(self.units))}
        root = visit(key, 3)
        return dict(va=va, root=root, file=key[0], sections=cache)


def capture(out):
    subjects = json.loads((HERE/'inputs.json').read_bytes())['functions']
    deps = out/'artifacts/release/deps'
    for name in NAMES:
        files = sorted((out/'shared').glob('*.o')) if name == 'shared' else sorted(deps.glob(name+'-*.o'))
        keep = [p for p in files if re.search(r'\.(?:checkpoint_listing|restore_words|checkpoint_retries|'
                r'save_height|checkpoint_scan|copy_evm|node115_restore_copy|shlex|rmp_serde|anyhow|'
                r'node115_db|node115_checkpoin[t_])(?:[.-])',p.name)]
        c = Compiler(keep)
        print('crate', name, len(keep), 'files', len(c.symbols), 'functions')
        for va, r in subjects.items():
            if 'exact-copy-registration' in r['compiler_evidence'] or not r['fields']:
                continue
            if name == 'shared' and 'shared-rebuilt' not in r['compiler_path']:
                continue
            for key in c.groups.get(r['compiler_sha256'], []):
                if not any(x in r['compiler_path'] for x in ('checkpoint','restore')):
                    continue
                if name != 'shared' and not (
                    (name == 'restore_words' and 'restore-directory' in r['compiler_path']) or
                    (name == 'copy_evm' and 'restore-mode' in r['compiler_path']) or
                    (name == 'checkpoint_listing' and 'listing/rebuilt' in r['compiler_path']) or
                    (name == 'checkpoint_retries' and 'retries' in r['compiler_path']) or
                    (name == 'save_height' and 'savep' in r['compiler_path']) or
                    (name == 'checkpoint_scan' and 'scan-errors' in r['compiler_path'])):
                    continue
                g = c.graph(va, key, {f['offset'] for f in r['fields']})
                root = g['sections'][g['root']]
                if [f['offset'] for f in root['fields']] != r['compiler_fields']:
                    continue
                print(va, name, g['root'], root['symbol'][:48], len(g['sections']))
                yield g


def selected(graphs):
    """Keep one compiler graph per shape, following the constructors into their own accessors."""
    selected = {}
    for g in graphs:
        v, k, sections = g['va'], g['root'], g['sections']
        if v in ('0x14cb630','0x14cb970','0x4302f70','0x4302ff0','0x4303060'):
            constructor = '0x14cbe80' if v.startswith('0x14') else '0x4303220'
            owner, = [b for b in graphs if b['va'] == constructor]
            targets = {f.get('child') for t in owner['sections'].values()
                       if len(t['raw']) == 96 for f in t['fields']}
            if k not in targets:
                continue
        if v == '0x14c5370' and 'QuoteError' not in sections[k]['symbol']:
            continue
        if v in ('0x15b58c0', '0x15b59e0'):
            # Only the common shape is used for the pair. Preserve both
            # specializations as controls, independent of section order.
            import capstone
            c = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
            projection = sections[sections[k]['fields'][0]['child']]
            ins = list(c.disasm(bytes.fromhex(projection['raw']), 0))
            jumps = [ins[i+1].mnemonic for i, op in enumerate(ins) if
                     op.mnemonic == 'test' and op.op_str == 'byte ptr [rax + 0x18], 1']
            check(len(jumps) == 2 and len(set(jumps)) == 1, 'listing predicate pair')
            if jumps[0] != ('jne' if v == '0x15b58c0' else 'je'):
                continue
        check(v not in selected, 'multiple compiler roles')
        selected[v] = g
    check(len(selected) == 25, 'compiler inventory')
    return selected


if __name__ == '__main__':
    output = selected(list(capture(Path(sys.argv[1]))))
    Path(sys.argv[2]).write_text(json.dumps(output, indent=2, sort_keys=True)+'\n')
