"""RE-009 #3910. Offline descriptor, option and error data proof for node 115."""
import argparse
import bisect
import csv
from collections import Counter
import hashlib
import io
import json
from pathlib import Path
import struct
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
PACK = 'research/work-items/' + HERE.name
NODE = 'artifacts/node/115/hl-node'
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
LINK = 'RE-002-node115-rocksdb-snappy-'
TABLES = 'RE-002-i11363-rela-dyn-rocksdb-vtables'
GOT = 'RE-002-i11363-rela-dyn-rocksdb-got-and-strings'
CPP = 'RE-002-i11363-cpp-vtables-typeinfo'
OWNED = 'RE-009-i3910-owned-placement'


def check(ok, message):
    if not ok:
        raise ValueError(message)


def one(seq):
    out, = seq
    return out


def sha(data):
    return hashlib.sha256(data).hexdigest()


def encode(data):
    return (json.dumps(data, indent=2, sort_keys=True) + '\n').encode()


def relative(slot, destination):
    return struct.pack('<QQq', slot, 8, destination)


def readword(data, pos):
    return struct.unpack_from('<i', data, pos)[0]


class Image:
    def __init__(self, root):
        self.raw = (root / NODE).read_bytes()
        check(sha(self.raw) == DIGEST, 'node #115 SHA-256')
        elf = ELFFile(io.BytesIO(self.raw))
        check(elf['e_machine'] == 'EM_X86_64' and elf.little_endian, 'ELF architecture')
        self.secs = {s.name: s for s in elf.iter_sections() if s['sh_flags'] & 2}
        hdr = self.secs['.eh_frame_hdr']
        base, data = hdr['sh_addr'], hdr.data()
        check(data[:4] == bytes.fromhex('011b033b'), 'encoding')
        self.fdes = {base + pc: base + pos for pc, pos in struct.iter_unpack('<ii', data[12:])}
        self.md = Cs(CS_ARCH_X86, CS_MODE_64)
        self.md.detail = True
        self.paths = {}
        self.insns = {}
        self.disasm = {}
        self.bodies = {}
        self.relas = self.secs['.rela.dyn']
        self.dynamic = {}
        self.rank = {}
        for i, (slot, info, dest) in enumerate(struct.iter_unpack('<QQq', self.relas.data())):
            check(slot not in self.rank, 'duplicate dynamic relocation')
            self.rank[slot] = self.relas['sh_addr'] + 24 * i
            self.dynamic[slot] = (info, dest)

    def within(self, sec, a, n=1):
        s = self.secs[sec]
        return s['sh_addr'] <= a and a + n <= s['sh_addr'] + s['sh_size']

    def get(self, sec, a, n):
        s = self.secs[sec]
        check(self.within(sec, a, n) and s['sh_type'] != 'SHT_NOBITS', (sec, hex(a), n))
        p = a - s['sh_addr'] + s['sh_offset']
        return self.raw[p:p + n]

    def body(self, a):
        if a not in self.bodies:
            fde = self.fdes[a]
            delta, n = struct.unpack('<iI', self.get('.eh_frame', fde + 8, 8))
            check(fde + 8 + delta == a and n, 'FDE mismatch')
            self.bodies[a] = self.get('.text', a, n)
            self.paths[hex(a)] = dict(fde=hex(fde), size=n, sha256=sha(self.bodies[a]))
        return self.bodies[a]

    def decode(self, a):
        if a not in self.insns:
            body = self.body(a)
            code = {i.address: i for i in self.md.disasm(body, a)}
            check(sum(i.size for i in code.values()) == len(body), 'instruction coverage')
            self.insns[a] = code
        return self.insns[a]

    def op(self, a, pc, mnemonic=None, operand=None):
        i = self.decode(a)[pc]
        if mnemonic:
            check(i.mnemonic == mnemonic, (hex(pc), mnemonic, i.mnemonic))
        if operand:
            check(i.op_str == operand, (hex(pc), operand, i.op_str))
        self.disasm[pc] = (hex(a), hex(pc), i.bytes.hex(), i.mnemonic + ' ' + i.op_str)
        return i

    def at(self, a, pc):
        i = self.op(a, pc)
        check(any(o.type == X86_OP_MEM and o.mem.base == X86_REG_RIP for o in i.operands), hex(pc))
        return pc + i.size + i.disp

    def edge(self, a, pc, target, mnemonic='call'):
        i = self.op(a, pc, mnemonic)
        if i.operands[0].type == X86_OP_IMM:
            check(i.operands[0].imm == target, hex(pc))
        else:
            slot = self.at(a, pc)
            check(self.dynamic[slot] == (8, target), 'GOT edge ' + hex(pc))
        self.body(target)


class Proof:
    def __init__(self, root, compiler):
        self.root = root
        self.inputs = {}
        self.compiler = json.loads(compiler.read_bytes())
        self.inputs[PACK + '/compiler.json'] = sha(compiler.read_bytes())
        self.img = Image(root)
        self.proposed = []
        self.omitted = []
        self.report = {}
        self.noise = {}
        sys.path.insert(0, str(root / 'tools'))
        from byte_progress import compare_data
        self.compare = compare_data

    def load(self, packet, file):
        path = 'research/work-items/' + packet + '/' + file
        data = (self.root / path).read_bytes()
        self.inputs[path] = sha(data)
        return json.loads(data) if file.endswith('.json') else data

    def submit(self, sec, va, data, label, dep, basis, origin, fields=()):
        fields = list(fields)
        check(any(b for b in data), 'pure pointers may not be proposed')
        target = self.img.get(sec, va, len(data))
        match = self.compare(data, target, fields, self.img.dynamic, va)
        check(match['raw_equal'] and match['relocation_qualified'], label)
        self.proposed.append((va, data, dict(address=va, size=len(data), section=sec,
            label=label, dependency=dep, source_kind=origin, boundary_basis=basis,
            relocations=fields, comparison=match, target_body_sha256=sha(target))))

    def rows(self, sec, base, raw, label, members, excluded, dep):
        # No record bytes, symbol targets or slot addresses come from .rela.dyn.
        # Rank is the only ELF placement input here, as in RE-002 #11363.
        check(raw == self.img.get(sec, base, len(raw)), label + ' data')
        check(set(offset for offset, _ in members) ==
              {i for i in range(len(raw)) if base + i in self.img.rank}, label + ' slots')
        packed = []
        records = []
        for offset, dest in members:
            slot = base + offset
            calculated = relative(slot, dest)
            rank = self.img.rank[slot]
            records.append(dict(slot=hex(slot), destination=hex(dest), record=hex(rank),
                                prior=slot in excluded))
            check(calculated == self.img.get('.rela.dyn', rank, 24), label + ' RELA ' + hex(slot))
            if slot in excluded:
                continue
            if packed and packed[-1][0] + len(packed[-1][1]) == rank:
                packed[-1][1] += calculated
            else:
                packed.append([rank, calculated])
        for addr, data in packed:
            self.submit('.rela.dyn', addr, data, label + ' dynamic relocation' +
                        ('s' if len(data) > 24 else ''), dep,
                        'Whole consecutive Elf64_Rela records. ELF supplies comparison rank only.',
                        'GCC 13.3 RocksDB 8.1.1 object and disjoint placements' if dep == 'native-libraries'
                        else 'Rust 1.95.0 ThinLTO object and disjoint callers, helpers and peers')
        return records

    def native(self):
        img = self.img
        code = self.compiler['native']['code']
        linked = {}
        members = {}
        for part in ('source-link', 'text-tail'):
            p = LINK + part
            report = self.load(p, 'linked-comparison.json')
            check(report['target_sha256'] == DIGEST, 'GCC link target')
            if part == 'source-link':
                pools = {x['width']: x for x in report['merge_classes'] if x['strings']}
            for row in report['records']:
                if len(row['builds']) != 1:
                    continue
                b = row['builds'][0]
                key = b['unit'].split('-', 1)[1][:-2] + '/.text.' + b['symbol']
                linked[row['start']] = (row, b)
                if key in code:
                    check(code[key] == row['unlinked_sha256'], 'fresh GCC input ' + key)
                    body = img.body(row['start'])
                    check(sha(body) == row['sha256'] and len(body) == row['end'] - row['start'], key)
                    members[row['start']] = key
        check(len(members) == 46, 'unlinked object attribution')
        self.report['native_peers'] = {hex(a): name for a, name in sorted(members.items())}

        # The code-side witnesses include two independent references to the
        # empty, 1-byte-aligned string. A scan for one NUL alone is ambiguous.
        empty = img.at(0x5d83f80, 0x5d83f99)
        check(empty == img.at(0x5d979f0, 0x5d97a09), 'empty merge anchor')
        for a in (0x5d83f80, 0x5d979f0):
            off, _, _, dest, add = one(f for f in linked[a][1]['fields'] if f[0] == 28)
            check(dest == empty and add == -4 and a in members, 'empty source xref')
        check(img.get('.rodata', empty, 1) == bytes(1), 'empty string')
        self.maps(linked, members)
        self.native_paths()
        layout = self.load(TABLES, 'sections.tsv').decode().splitlines()[1:]
        layout = {v[5]: v for v in (line.split('\t') for line in layout)}
        old = self.load(TABLES, 'summary.json')['records']['relative_slots_not_predicted']
        prior = {int(x['slot_va'], 16): int(x['target_va'], 16) for x in csv.DictReader(
            io.StringIO(self.load(GOT, 'relocations.tsv').decode()), delimiter='\t')
            if x['kind'] == 'merged_str'}
        check(len(prior) == 18, 'concurrent registrations')
        tables = {}
        assigned = {}
        labels = {'env': 'Logger::Logv names', 'status': 'Status::ToString subcodes',
                  'format': 'DBOptions host ID keyword', 'cache_key': 'CacheKey process counter',
                  'block_based_table_factory': 'Block cache compatibility marker'}
        for symbol, item in self.compiler['native']['tables'].items():
            section, base, size, align, filename, _ = layout[item['section']]
            base = int(base, 16)
            check(int(size) == item['size'] and int(align) == item['alignment']
                  and base % int(align) == 0 and filename[5:-2] == item['unit'], symbol)
            witnesses = []
            for a in members:
                for off, kind, sym, dst, add in linked[a][1]['fields']:
                    if sym not in (symbol, item['section']):
                        continue
                    check(kind in (2, 42) and dst == base and add == -4, (symbol, off, kind, dst, add))
                    # PC32 in the linked body can be a relaxed GOTPCRELX.
                    insn = one(i for i in img.decode(a).values() if i.address + i.disp_offset == a + off)
                    check(img.at(a, insn.address) == base, symbol)
                    witnesses.append(hex(insn.address))
            check(witnesses, 'missing disjoint operand ' + symbol)
            label = labels[item['unit']]
            raw = bytes.fromhex(item['data'])
            check(len(raw) == item['size'], 'section size')
            record = dict(base=hex(base), witnesses=witnesses, size=len(raw))
            tables[symbol] = record
            if not item['entries']:
                self.submit(section, base, raw, label, 'native-libraries',
                            'Whole STT_OBJECT input section bound by GCC PC-relative operand',
                            'RocksDB 8.1.1 compiled by GCC 13.3')
                continue
            fields = []
            for ref in item['entries']:
                literal = bytes.fromhex(ref['literal'])
                width = ref['alignment']
                interval = pools[width]
                lo, hi = interval['first'], interval['end']
                pool = img.get('.rodata', lo, hi - lo)
                if literal == bytes(1):
                    dest = empty
                else:
                    candidates = []
                    i = pool.find(literal)
                    while i >= 0:
                        if not (lo + i) % width:
                            candidates.append(lo + i)
                        i = pool.find(literal, i + 1)
                    dest = one(candidates)
                    self.submit('.rodata', dest, literal, label + ' / ' + literal[:-1].decode(),
                                'native-libraries',
                                'Complete NUL-terminated SHF_MERGE string reached by a GCC data relocation',
                                'RocksDB 8.1.1 GCC 13.3 string. Unique in its source-linked merge class.')
                check(lo <= dest < hi and ref['kind'] == 1, 'pool range')
                slot = base + ref['offset']
                if slot in prior:
                    check(prior[slot] == dest, 'registered addend disagreement')
                assigned[slot] = dest
                fields.append((ref['offset'], dest))
            check(len(raw) == 8 * len(fields) and raw == bytes(len(raw)), 'pointer table')
            record['rows'] = self.rows(section, base, raw, label, fields, prior, 'native-libraries')
        check(set(assigned) == {int(s, 16) for s in old} and set(prior) <= set(assigned), 'slot inventory')
        self.report['native_data'] = tables
        self.report['string_pools'] = pools
        self.report['native_empty_xref'] = hex(empty)
        self.report['new_native_relocations'] = [hex(x) for x in sorted(set(assigned) - set(prior))]

    def maps(self, linked, members):
        img = self.img
        native = self.compiler['native']
        self.report['layout'] = self.compiler['layout']
        bss = {}
        for symbol, item in native['bss'].items():
            refs = []
            for a in members:
                for off, kind, sym, dst, add in linked[a][1]['fields']:
                    if sym not in (symbol, item['section']) or add != -4 or kind not in (2, 42):
                        continue
                    i = one(i for i in img.decode(a).values() if i.address + i.disp_offset == a + off)
                    check(img.at(a, i.address) == dst, 'BSS placement ' + sym)
                    refs.append((dst, hex(i.address)))
            addr = one(set(dst for dst, _ in refs))
            n = item['size']
            check(img.within('.bss', addr, n) and img.secs['.bss']['sh_type'] == 'SHT_NOBITS'
                  and addr % item['alignment'] == 0, symbol)
            check(n == (32 if 'FamilyName' in symbol else 56), 'ABI of static object')
            bss[symbol] = dict(address=hex(addr), bytes=n, xrefs=[pc for _, pc in refs])
        self.report['runtime_objects'] = bss
        prev = self.load(CPP, 'records.json')
        check(prev['target_sha256'] == DIGEST, 'CPP target')
        cpp = {r['symbol']: r for r in prev['records']}
        anchors = {int(r['section_address'], 16) + int(r['offset']): r for r in csv.DictReader(
            io.StringIO(self.load(TABLES, 'relocations.tsv').decode()), delimiter='\t')}
        interface = {}
        for symbol, obj in native['vtables'].items():
            row = cpp[symbol]
            va = row['address']
            check(obj['size'] == row['size'] and
                  obj['sha256'] == sha(img.get('.data.rel.ro', va, obj['size'])) == row['sha256'], symbol)
            check(len(obj['entries']) == len(row['relocations']) == obj['size'] // 8 - 1, symbol)
            for (off, kind, sym, add), reg in zip(obj['entries'], row['relocations']):
                other = anchors[va + off]
                check(kind == 1 and other['symbol'] == sym and reg['offset'] == off and
                      int(other['addend']) == add and int(other['target_address'], 16) + add == reg['addend']
                      and img.dynamic[va + off] == (8, reg['addend']), 'C++ slot ' + sym)
                if off > 8:
                    check(reg['addend'] in img.fdes, sym)
            interface[symbol] = dict(address=hex(va), registered=row['id'], slots=len(obj['entries']),
                                     rtti=hex(img.dynamic[va + 8][1]))
        self.report['cpp_tables'] = interface

    def native_paths(self):
        img = self.img
        cfg = self.compiler['layout']
        check((cfg['name'], cfg['descriptor_align'], cfg['options']) == (0, 8, cfg['string_bytes'])
              and cfg['descriptor_bytes'] == cfg['string_bytes'] + cfg['cf_options_bytes']
              and cfg['options_bytes'] == cfg['db_options_bytes'] + cfg['cf_options_bytes'],
              'compiler layout arithmetic')
        for a in (0x4524660, 0x57c6530):
            expected = [0x5d34b20, 0x5d35250, 0x5d35ae0, 0x5d34c40, 0x5d35660,
                        0x5d34c50, 0x5d34c60, 0x5d356e0]
            found = []
            for pc, ins in img.decode(a).items():
                if ins.mnemonic != 'call' or not ins.disp:
                    continue
                slot = pc + ins.size + ins.disp
                k, value = img.dynamic.get(slot, (0, 0))
                if k == 8 and 0x5d30000 <= value < 0x5d40000:
                    img.edge(a, pc, value)
                    found.append(value)
                    if len(found) == len(expected):
                        break
            check(found == expected, 'options creation and setters')
        cfg_addr = 0x60b2db0
        img.op(0x5d34b20, 0x5d34b28, 'mov', f"edi, {cfg['block_options_bytes']:#x}")
        img.op(0x5d35660, 0x5d35665, 'mov', f"edi, {cfg['options_bytes']:#x}")
        img.edge(0x5d35660, 0x5d3567a, cfg_addr)
        img.edge(0x5d35660, 0x5d35686, 0x60b3fb0)
        img.op(0x5d35ae0, 0x5d35af9, 'mov', f"qword ptr [rdi + {cfg['block_cache']:#x}], rax")
        img.op(0x5d34c40, 0x5d34c44, 'mov', f"qword ptr [rdi + {cfg['block_size']:#x}], rsi")
        check(cfg['create_if_missing'] == 0, 'create_if_missing offset')
        img.op(0x5d34c50, 0x5d34c57, 'setne', 'byte ptr [rdi]')
        img.op(0x5d34c60, 0x5d34c64, 'mov', f"qword ptr [rdi + {cfg['write_buffer_size']:#x}], rsi")
        img.op(0x5d356e0, 0x5d35719, 'mov', f"qword ptr [rbx + {cfg['table_factory']:#x}], rbp")
        img.edge(0x5d356e0, 0x5d356f5, 0x60dbd80)
        img.edge(0x60dbd80, 0x60dbda0, 0x60db710)
        op = 0x5e65530
        flag = cfg['persist_stats_to_disk']
        img.op(cfg_addr, 0x60b2f42, 'mov', f'byte ptr [rbx + {flag:#x}], 0')
        img.op(0x60b3280, 0x60b362d, 'movzx', f'eax, byte ptr [rbp + {flag:#x}]')
        img.op(0x60b3280, 0x60b3634, 'mov', f'byte ptr [rbx + {flag:#x}], al')
        img.edge(0x5d33cb0, 0x5d33cf4, op)
        stack = img.op(op, 0x5e65550, 'lea', 'r14, [rsp + 0x360]').disp
        img.op(op, 0x5e65562, 'mov', 'rdi, r14')
        img.edge(op, 0x5e65578, 0x60b3280)
        img.edge(op, 0x5e65583, 0x60b45e0)
        for address, initial, literal, constructor, use, value in (
            (0x65002a0, 0x5d845e0, 0x5d845e7, 0x5d845f1, 0x5e65588, b'default\0'),
            (0x6500280, 0x5d8460b, 0x5d84612, 0x5d8461c, 0x5e65ba7, b'___rocksdb_stats_history___\0')):
            check(img.at(0x5d83f80, initial) == img.at(op, use) == address, 'string object')
            check(img.get('.rodata', img.at(0x5d83f80, literal), len(value)) == value, 'family name')
            img.edge(0x5d83f80, constructor, 0x5d4ab80)
        for pc, bypass in [(0x5e65b99, 0x5e66189), (0x5e661c4, 0x5e661e5)]:
            img.op(op, pc, 'cmp', f'byte ptr [rsp + {stack+flag:#x}], 0')
            img.op(op, pc + 8, 'je', hex(bypass))
        for pc in (0x5e65ae2, 0x5e660ef):
            img.op(op, pc, 'add', f"qword ptr [rsp + 0x28], {cfg['descriptor_bytes']:#x}")
        img.edge(op, 0x5e661b5, 0x5e65470)
        img.edge(0x5d39590, 0x5d3968a, 0x5d38140)
        img.op(0x5d38140, 0x5d38178, 'add', f"rdi, {cfg['options']:#x}")
        img.op(0x5d38140, 0x5d38194, 'add', f"qword ptr [rbx + 8], {cfg['descriptor_bytes']:#x}")
        img.edge(0x5d39590, 0x5d3971f, 0x5e65470)
        img.edge(0x5e65470, 0x5e65490, 0x5e62c50)
        img.edge(0x5e62c50, 0x5e62d19, 0x60b94c0)
        img.edge(0x5e62c50, 0x5e641c9, 0x5d8ba30)
        img.edge(0x60b94c0, 0x60b9500, 0x60a6380)
        img.edge(0x60b94c0, 0x60b950f, 0x60881b0)
        img.edge(0x60a6380, 0x60a63ad, 0x60a47f0)
        img.edge(0x60881b0, 0x60881dd, 0x6086e00)
        for pc in (0x60b9529, 0x60b9599):
            img.op(0x60b94c0, pc, 'call', 'qword ptr [rax + 0x30]')
        # Native class registration sites and the address-point + 0x30 slot.
        for a, table, vt, fetch, address, call in (
                (0x60a47f0, 0x60a483b, 0x64d3628, 0x60a4901, 0x6506dc0, 0x60a492a),
                (0x60a47f0, 0x60a494d, 0x64d36a8, 0x60a50ba, 0x6506d80, 0x60a50f2),
                (0x6086e00, 0x608724d, 0x64d3128, 0x608748a, 0x6506b20, 0x608749a),
                (0x6086e00, 0x6087533, 0x64d31a8, 0x6087cde, 0x6506ae0, 0x6087ce8),
                (0x60db710, 0x60db73c, 0x64d39a8, 0x60db9cb, 0x6507540, 0x60db9db)):
            check(img.at(a, table) == vt and img.at(a, fetch) == address, 'option map reference')
            img.edge(a, call, 0x6099ce0)
            check(img.dynamic[vt + 16 + 0x30] == (8, 0x60d8b10 if a == 0x60db710 else 0x6096790),
                  'ValidateOptions method')
        check(img.at(0x5d8ba30, 0x5d8ba34) == 0x64c9b60 and
              img.at(0x5d356e0, 0x5d35724) == 0x64c8738, 'handle or shared pointer')
        for a, adjust, store in ((0x5d8ba30, 0x5d8ba43, 0x5d8ba4b), (0x60db710, 0x60db753, 0x60db75f)):
            img.op(a, adjust, 'add', 'rax, 0x10')
            img.op(a, store, 'mov', 'qword ptr [rdi], rax')
        img.edge(0x60d8b10, 0x60d97c5, 0x5daf520)
        for caller, failed in ((0x5d33cb0, 0x5d33d06), (0x5d39590, 0x5d39737)):
            img.edge(caller, failed, 0x5d2e0e0)
        img.edge(0x5d2e0e0, 0x5d2e114, 0x61cfed0)
        img.edge(0x5e62c50, 0x5e63546, 0x5fcf060)
        img.op(0x5fcf060, 0x5fcf11f, 'call', 'qword ptr [rax + 0x28]')
        img.edge(0x5fcd400, 0x5fcd40e, 0x5fcd2c0, 'jmp')

    def rust(self):
        img = self.img
        c = self.compiler
        thin = c['thin']['sections']
        baseline = c['baseline']['sections']
        py = 'src/node115-db/vendor/rocksdb-0.21.0/src/lib.rs'
        lib = (self.root / py).read_bytes()
        check(sha(b''.join(lib.splitlines(keepends=True)[163:167])) == c['declaration_sha256'],
              'rocksdb Error declaration')
        self.inputs[py] = sha(lib)
        owned = self.load(OWNED, 'records.json')
        check(owned['target_sha256'] == DIGEST, 'owned target')
        witnesses = owned['predictions']

        def section(mapping, prefix, size):
            return one((n, v) for n, v in mapping.items()
                       if n.startswith(prefix) and len(v['data']) == 2 * size)

        def code_shape(mapping):
            return sorted(len(bytes.fromhex(v['data'])) for k, v in mapping.items()
                          if k.startswith('.text._ZN'))

        def got(a):
            return one(slot for slot, pair in img.dynamic.items()
                       if pair == (8, a) and img.within('.got', slot, 8))

        def link(name, start, destinations):
            item = thin[name]
            raw = bytes.fromhex(item['data'])
            actual = img.body(start)
            out = bytearray(raw)
            check(len(actual) == len(raw) and len(destinations) == len(item['entries']), name)
            for (off, kind, sym, add), va in zip(item['entries'], destinations):
                check(kind in (2, 9) and add == -4 and raw[off:off + 4] == bytes(4), sym)
                struct.pack_into('<i', out, off, va + add - (start + off))
                ins = one(i for i in img.decode(start).values() if i.address + i.disp_offset == start + off)
                check(img.at(start, ins.address) == va, sym)
            check(out == actual, 'helper identity ' + name)
            return dict(start=hex(start), bytes=len(raw), raw_equal=sum(a == b for a, b in zip(raw, actual)),
                        linked_sha256=sha(out), destinations=list(map(hex, destinations)))

        check(code_shape(baseline) == [20, 24, 67] and code_shape(thin) == [20, 21, 177],
              'plain and ThinLTO controls')
        error_name, error = one((k, v) for k, v in thin.items()
                                if k.startswith('.data.rel.ro.') and len(v['entries']) == 2)
        field_name, field = one((k, v) for k, v in thin.items()
                                if k.startswith('.data.rel.ro.') and len(v['entries']) == 1)
        (_, _, drop, _), (_, _, debug, _) = error['entries']
        (_, _, string, _), = field['entries']
        for obj, slots in ((error, [0, 24]), (field, [24])):
            check([(o, k, a) for o, k, _, a in obj['entries']] == [(s, 1, 0) for s in slots], slots)
        check('drop_in_place$LT$rocksdb..Error' in drop and 'rocksdb..Error$u20$as' in debug
              and '$RF$T$u20$as$u20$core..fmt..Debug' in string, 'Rust vtable targets')
        check('_rjem_sdallocx' == thin[drop]['entries'][0][2] and
              '5Debug3fmt' in thin[string]['entries'][0][2], 'GOT targets')
        unwrap_name, unwrap = section(thin, '.rodata.', 43)
        type_name, typename = section(thin, '.rodata.', 5)
        message_name, message = section(thin, '.rodata.', 7)
        check([r[2] for r in thin['.text.check_open']['entries'][:2]] == [unwrap_name, error_name]
              and [r[2] for r in thin[debug]['entries'][:3]] == [type_name, message_name, field_name],
              'typed Rust caller and derived formatter')
        check(img.get('.rodata', 0x46e92e, 2) == b' }' and img.get('.rodata', 0x46e84c, 1) == b'}',
              'registered formatting punctuation')
        field_raw = bytes.fromhex(field['data'])
        prior_calls = [('evm', 0x4524660, 0x4524995, 0x45249af, 0x45249b4),
                       ('core', 0x57c6530, 0x57c6e21, 0x57c6e3e, 0x57c6e43)]
        pairs = []
        for role, owner, load, length, fail in prior_calls:
            # Caller bytes locate each input independent of both new RELA runs.
            img.op(owner, length, 'mov', 'esi, 0x2b')
            img.edge(owner, fail, 0x1680c30)
            check(img.get('.rodata', img.at(owner, load), 43) == bytes.fromhex(unwrap['data']), role)
            vtable = img.at(owner, load + 7)
            # Consume only the disjoint code candidates, never the prior table predictions.
            destroy, formatter = [int(witnesses['code.' + role + '_error_' + k]['va'], 16)
                                  for k in ('destroy', 'debug')]
            cls, member, nested = [img.at(formatter, formatter + n) for n in (20, 49, 56)]
            pairs.append((role, vtable, destroy, formatter, cls, member, nested))
        held_out = {v + off for _, v, _, _, _, _, t in pairs for off in (0, 24)} | {x[-1] + 24 for x in pairs}
        # One structural placement hypothesis. The most recent preceding complete
        # reference vtable of this shape in the same relro section shares its method.
        # Both tested nested vtables are excluded from this peer search.
        reference = bytes.fromhex(thin[string]['data'])
        sig = got(0x1689750)
        eligible = []
        for slot, (typ, target) in img.dynamic.items():
            if (typ != 8 or not img.within('.data.rel.ro', slot - 24, 32)
                    or any(slot - 24 <= a < slot + 8 for a in held_out)):
                continue
            if target not in img.fdes or img.get('.data.rel.ro', slot - 24, 32) != field_raw:
                continue
            fde = img.fdes[target]
            if readword(img.get('.eh_frame', fde + 12, 4), 0) != 20:
                continue
            expect = reference[:16] + struct.pack('<i', sig - (target + 20))
            if img.get('.text', target, 20) == expect:
                eligible.append((slot - 24, target))
        rust = {}
        for role, vt, d, f, label, msg, nested in pairs:
            prefix = role + ' RocksDB error '
            peer, ptr = max(p for p in eligible if p[0] < nested)
            drops = link(drop, d, [got(0x635de30)])
            dbg = link(debug, f, [label, msg, nested, got(0x167d950), 0x46e92e, 0x46e84c])
            formatter = link(string, ptr, [sig])
            erows = self.rows('.data.rel.ro', vt, bytes.fromhex(error['data']), prefix + 'Debug',
                              [(0, d), (24, f)], set(), 'vendored-crates')
            frows = self.rows('.data.rel.ro', nested, field_raw, prefix + 'message Debug',
                              [(24, ptr)], set(), 'rust-alloc')
            self.submit('.data.rel.ro', nested, field_raw, prefix + 'message &String Debug vtable',
                        'rust-alloc', 'Whole Rust input section selected by derived Error::fmt',
                        'Rust 1.95.0 ThinLTO. String reference formatter placed by a preceding disjoint vtable.',
                        [dict(offset=24, width=8, kind=8, addend=ptr)])
            for va, src, item in ((label, typename, 'type name'), (msg, message, 'field name')):
                data = bytes.fromhex(src['data'])
                check(img.get('.rodata', va, len(data)) == data, prefix + item)
                if va == 0x935e5b:  # Already registered.
                    continue
                self.submit('.rodata', va, data, prefix + item, 'vendored-crates',
                            'Complete Rust literal input section and matching Error::fmt PC32',
                            'Rust 1.95.0 derived Debug from the vendored rocksdb 0.21.0 Error')
            rust[role] = dict(outer=hex(vt), nested=hex(nested), preceding=hex(peer), drop=drops,
                              debug=dbg, message_debug=formatter, outer_records=erows, nested_records=frows)
        self.report['rust'] = rust

    def controls(self):
        img = self.img
        rejected = Counter()

        def expect(name, fn):
            try:
                fn()
            except ValueError:
                rejected[name] += 1
                return
            raise ValueError('accepted corrupted ' + name)

        def identity(raw, target, fields, base):
            comp = self.compare(raw, target, fields, img.dynamic, base)
            check(comp['raw_equal'] and comp['relocation_qualified'], 'raw or relative mismatch')

        def mutate(data, i):
            return data[:i] + bytes([data[i] ^ 1]) + data[i + 1:]

        nested = []
        for a, data, row in self.proposed:
            target = img.get(row['section'], a, len(data))
            fields = row['relocations']
            for i in range(len(data)):
                expect('one bit per proposed byte', lambda: identity(mutate(data, i), target, fields, a))
            if fields:
                nested.append((a, data, fields))
                expect('dropped vtable slot', lambda: identity(data, target, [], a))
                expect('wrong relocation kind', lambda: identity(data, target, [dict(fields[0], kind=2)], a))
            if row['section'] == '.rela.dyn':
                for i in range(0, len(data), 24):
                    slot, kind, dest = struct.unpack_from('<QQq', data, i)
                    check(kind == 8, 'relative')
                    for key, bad in [('moved slot', relative(slot + 8, dest)),
                                     ('wrong destination', relative(slot, dest + 1))]:
                        expect(key, lambda: check(data[i:i + 24] == bad, key))
        check(len(nested) == 2 and nested[0][2] != nested[1][2], 'distinct helper copies')
        for a, data, fields in nested:
            other = one(fs for _, _, fs in nested if fs != fields)
            expect('swapped identical-layout methods', lambda: identity(data, data, other, a))
        # Every remaining C++ string ambiguity has a real other occurrence.
        ambiguous = []
        ro = img.secs['.rodata']
        buf = ro.data()
        for slot_str in self.report['new_native_relocations']:
            slot = int(slot_str, 16)
            rank = img.rank[slot]
            good = img.get('.rela.dyn', rank, 24)
            dest = img.dynamic[slot][1]
            n = buf.index(b'\0', dest - ro['sh_addr']) - (dest - ro['sh_addr']) + 1
            literal = img.get('.rodata', dest, n)
            start = buf.find(literal)
            if start + ro['sh_addr'] == dest:
                start = buf.find(literal, start + 1)
            other = start + ro['sh_addr']
            check(start >= 0 and other != dest and img.get('.rodata', other, n) == literal, 'valid decoy')
            expect('wrong equal-byte string', lambda: check(good == relative(slot, other), slot))
            ambiguous.append(dict(slot=hex(slot), expected=hex(dest), equal_bytes_elsewhere=hex(other)))
        for name, obj in self.report['runtime_objects'].items():
            expect('attempted file read of NOBITS',
                   lambda: img.get('.bss', int(obj['address'], 16), obj['bytes']))
        for field in ('descriptor_bytes', 'persist_stats_to_disk', 'block_cache', 'write_buffer_size'):
            old = self.compiler['layout'][field]
            self.compiler['layout'][field] = old + 1
            try:
                expect('wrong compiler offset or size', self.native_paths)
            finally:
                self.compiler['layout'][field] = old
        check(len(ambiguous) == 4, 'ambiguous literal count')
        self.report['controls'] = dict(rejected=dict(rejected), same_literal=ambiguous)
        print('Rejected controls', json.dumps(rejected, sort_keys=True))

    def build(self):
        self.native()
        self.rust()
        self.controls()
        blob = bytearray()
        records, rows = [], []
        last = 0
        for i, (va, data, record) in enumerate(sorted(self.proposed)):
            check(last <= va, 'internal overlap')
            last = va + len(data)
            relocs = record['relocations']
            source = dict(path=PACK + '/compiled.bin', encoding='binary', offset=len(blob), length=len(data),
                          body_sha256=sha(data))
            blob.extend(data)
            row = {k: v for k, v in record.items() if k not in ('comparison', 'relocations')}
            row.update(id='node115-storage-descriptor-' + format(va, 'x'), target='node115',
                       component=('foundation' if row['dependency'] == 'native-libraries' else 'storage'),
                       source=source, evidence=PACK + '/records.json',
                       relocations=(dict(path=PACK + '/records.json', pointer=['records', i, 'relocations'])
                                    if relocs else None))
            rows.append(row)
            records.append(dict(id=row['id'], offset=source['offset'], **record))
        asm = 'fde_start\tpc\tbytes\tinstruction\n' + ''.join(
            '\t'.join(op) + '\n' for _, op in sorted(self.img.disasm.items()))
        masks = sum(r['comparison']['relocation_bytes'] for r in records)
        totals = dict(windows=len(rows), raw_bytes=len(blob), equal_raw_bytes=len(blob),
                      relocated_bytes=masks, equal_non_relocation_bytes=len(blob)-masks)
        report = encode(dict(target=NODE, target_sha256=DIGEST, inputs=self.inputs, totals=totals,
                             records=records, fdes=self.img.paths, **self.report))
        files = {'records.json': report, 'compiled.bin': bytes(blob), 'disassembly.tsv': asm.encode()}
        proposal = dict(windows=[], data_windows=rows, evidence_sha256={
            PACK + '/' + f: sha(files[f]) for f in ('records.json', 'compiled.bin')})
        print('Linux x86-64 #115', DIGEST)
        print('Native compiler matches', len(self.report['native_peers']),
              'registered vtables', len(self.report['cpp_tables']), 'C++ slots',
              sum(x['slots'] for x in self.report['cpp_tables'].values()))
        print('NOBITS', len(self.report['runtime_objects']), 'objects, no file-backed windows')
        print('Native string records 22/22, including four previously ambiguous records')
        print('Rust error paths', json.dumps({k: [v['preceding'], v['nested']]
                                               for k, v in self.report['rust'].items()}, sort_keys=True))
        print('New dependency data only', json.dumps(totals, sort_keys=True))
        for name in sorted(files):
            print(sha(files[name]), name)
        return files, proposal


def registry(root, proposal, report):
    needs = [(r['address'], r['address'] + r['size'], r['id']) for r in proposal['data_windows']]
    ids = {r['id'] for r in proposal['data_windows']}
    ranges, seen = [], set()
    code = {int(a, 16): v for a, v in report['fdes'].items()}
    cpp = {int(v['address'], 16): v['registered'] for v in report['cpp_tables'].values()}
    counts = Counter()
    for kind, key in [('byte', 'windows'), ('data', 'data_windows')]:
        main = Path('research') / (kind + '-windows.json')
        for path in [main, *json.loads((root / main).read_bytes())['shards']]:
            doc = json.loads((root / path).read_bytes())
            for row in doc[key]:
                if row['target'] != 'node115':
                    continue
                if row['id'] in ids:
                    check(row == one(r for r in proposal['data_windows'] if r['id'] == row['id']),
                          'different proposal id ' + row['id'])
                    check(row['id'] not in seen, 'twice registered')
                    seen.add(row['id'])
                    continue
                counts[kind] += 1
                if kind == 'byte':
                    a = row['start']
                    if a in code and row['target_body_sha256'] == code[a]['sha256'] and (
                            row['end'] - a == code[a]['size']):
                        code.pop(a)
                else:
                    a = row['address']
                    ranges.append((a, a + row['size'], row['id']))
                    if a in cpp and row['id'] == cpp[a]:
                        cpp.pop(a)
    check(not code and not cpp, ('unregistered witness', list(map(hex, code)), cpp))
    ranges.sort()
    for lo, hi, ident in needs:
        i = max(0, bisect.bisect_left(ranges, (lo,)) - 1)
        while i < len(ranges) and ranges[i][0] < hi:
            check(ranges[i][1] <= lo, ('registry overlap', ident, ranges[i]))
            i += 1
    print('Registry excluding this packet', dict(counts), 'own rows', len(seen))
    print('External overlaps 0, registered full FDE witnesses', len(report['fdes']),
          'registered C++ tables', len(report['cpp_tables']))


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--root', type=Path, default=HERE.parents[2])
    cli.add_argument('--compiler', type=Path, default=HERE / 'compiler.json')
    cli.add_argument('--emit', action='store_true')
    cli.add_argument('--registry', action='store_true')
    cli.add_argument('--proposal', type=Path)
    args = cli.parse_args()
    proof = Proof(args.root.resolve(), args.compiler)
    files, proposal = proof.build()
    if args.registry:
        registry(proof.root, proposal, json.loads(files['records.json']))
    for filename, data in files.items():
        path = HERE / filename
        if args.emit:
            path.write_bytes(data)
        check(path.read_bytes() == data, 'replay mismatch ' + filename)
    if args.proposal:
        args.proposal.write_bytes(encode(proposal))


if __name__ == '__main__':
    main()
