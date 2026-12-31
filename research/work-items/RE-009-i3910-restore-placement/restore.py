"""RE-009 #3910. Predict restore fields from Rust objects and disjoint witnesses."""
import argparse
from bisect import bisect_left
import io
import json
import re
from pathlib import Path
import struct
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
WORK = Path('research/work-items')
sys.path.insert(0, str(WORK / 'RE-011-i3922-simulation-spawn'))
from spawn import byte_progress, check_plt, digest, direct, readers, require, unwind

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
LOAD, HEIGHT, SAVE, RESTORE = 0x422ebf0, 0x422f320, 0x422f670, 0x44681e0
READ, RMP, JSON_DROP = 0x422eb70, 0x422f740, 0x42327b0
WAVE = WORK/'RE-009-i3910-storage-relocations-wave4'
SOURCES = ('checkpoint-savep', 'restore-mode-dispatch')
TEMPLATE = {LOAD: '4load4json17', READ: '4load4read17', RESTORE: '8copy_evm7restore17',
            HEIGHT: '11save_height5savep17', SAVE: '11save_height5savep28',
            RMP: '11save_height5savep28', JSON_DROP: 'serde_json..error..Error$GT$17',
            0x43034f0: '4load6report17'}
CIE, PERSONALITY = 0x103d604, 0x64efa28
ANCHORS = {LOAD: READ, HEIGHT: 0x422f030, SAVE: RMP, RESTORE: 0x44680f0}
DIRECT = {LOAD: [(0x422e410, 0x422e644), (0x422e730, 0x422e99d)],
          SAVE: [(0x422ed40, 0x422ef9a), (0x422f030, 0x422f28a)],
          RESTORE: [(0x3915d30, 0x3915ed5), (0x434b9f0, 0x434bb4f)]}



def i32(b, k):
    return struct.unpack_from('<i', b, k)[0]


def equivalent(raw, code, fields):
    return byte_progress.compare(raw, code, fields)['relocation_qualified']


def placed(start, raw, fields):
    out = bytearray(raw)
    for field in fields:
        k = field['offset']
        disp = field['symbol_va'] + field['addend'] - start - k
        struct.pack_into('<i', out, k, disp)
    return bytes(out)


class Corpus:
    def __init__(self, path):
        objects = sorted(path.glob('load.load.*.rcgu.o' if path.name=='json' else '*.rcgu.o'))
        self.objs = [unwind.Object(p.read_bytes()) for p in objects]
        self.funcs = [(o, *f) for o in self.objs for f in o.functions()]

    def find(self, a, size):
        fs = [f for f in self.funcs if f[-1] == size and TEMPLATE[a] in f[1][0]]
        require(fs and len({f[0].body(*f[2:])[0] for f in fs}) == 1, f'Rust symbol {a:#x}')
        return fs[0]

    def section(self, o, idx):
        key, _, sh, val, _ = o.syms[idx]
        symbol = o.text(key)
        if sh:
            return o, sh, val
        ref, = [(owner, n, v) for owner in self.objs for k, _, n, v, _ in owner.syms
                if n and owner.text(k) == symbol]
        return ref

    def extract(self, f):
        o, names, sec, pos, size = f
        body, mask = o.body(sec, pos, size)
        fields = {}
        for k, width in mask:
            kind, idx, add = o.relocations(sec)[pos+k]
            require(width == 4 and kind in (2, 4, 9) and add in (-4, 20) and
                    body[k:k+4] == bytes(4), 'object RELA')
            key, _, sh, val, _ = o.syms[idx]
            sym = o.text(key)
            if not sym:
                sym = ELFFile(io.BytesIO(o.data)).get_section(sh).name
            fields[k] = dict(offset=k, width=width, kind=kind, addend=add, symbol=sym)
        return body, fields


def index_address(image, start):
    # Decode the independent .eh_frame_hdr binary search table.
    hdr = ELFFile(io.BytesIO(image.data)).get_section_by_name('.eh_frame_hdr')
    data = hdr.data()
    addr = hdr['sh_addr']
    count = i32(data, 8)
    require(data[:4] == bytes.fromhex('011b033b') and 12+8*count == len(data), 'FDE index')
    idx = bisect_left(range(count), start-addr, key=lambda i: i32(data, 12+8*i))
    require(idx < count and addr+i32(data, 12+8*idx) == start, 'FDE search')
    return addr+i32(data, 16+8*idx)


def metadata(f, image, target, a):
    o, names, sec, pos, size = f
    want, have = target.frame(a), o.frame(sec, pos)
    require(not unwind.differences(have, want) and have['sites'] == want['sites'] and
            have['filters'] == want['filters'] and want['cie_va'] == CIE and
            want['range'] == size and want['personality'] == 'rust_eh_personality',
            f'unwind mismatch {a:#x}')
    elf = ELFFile(io.BytesIO(o.data))
    eh = elf.get_section_by_name('.eh_frame').data()
    lsd = elf.get_section_by_name('.gcc_except_table.' + names[0])
    table = lsd.data()
    require(not elf.get_section_by_name('.rela' + lsd.name), 'LSDA relocation')
    refs = elf.get_section_by_name('.rela.eh_frame')
    syms = elf.get_section(refs['sh_link'])
    entries = {r['r_offset']: (r['r_info_type'], syms.get_symbol(r['r_info_sym']), r['r_addend'])
               for r in refs.iter_relocations()}
    off, = [k-8 for k, (t, sym, delta) in entries.items()
            if (t, sym['st_shndx'], sym['st_value'] + delta) == (2, sec, pos)]
    cf = off+4-i32(eh, off+4)
    end = off+4+i32(eh, off)
    cend = cf+4+i32(eh, cf)
    require([k for k in entries if off <= k < end or cf <= k < cend] ==
            [cf+19, off+8, off+17], 'frame field set')
    k, target_symbol, add = entries[off+17]
    require(k == 2 and add == 0 and
            elf.get_section(target_symbol['st_shndx']).name == lsd.name, 'LSDA pointer')
    k, slot_symbol, add = entries[cf+19]
    require((k, slot_symbol.name, add) == (2, 'DW.ref.rust_eh_personality', 0)
            and image.relative[PERSONALITY] == 0x5cad7b0, 'personality')
    # Predict the location independently of this FDE's LSDA operand. The
    # diagnostics have byte-identical unwind tables, so scanning by value
    # alone cannot distinguish them. Use their disjoint immediate neighbors.
    neighbor = ANCHORS[a]
    prev = target.frame(neighbor)
    if neighbor < a:
        lsda = prev['lsda_va'] + ((len(prev['lsda']) + 3) & ~3)
    else:
        lsda = prev['lsda_va'] - len(table)
    fde = index_address(image, a)
    require(prev['cie_va'] == CIE and fde == want['fde'] and lsda == want['lsda_va'],
            'independent FDE and LSDA placement')
    require(image.read(lsda, len(table), '.gcc_except_table') == table, 'LSDA bytes')
    placed_cie = bytearray(eh[cf:cend])
    placed_fde = bytearray(eh[off:end])
    struct.pack_into('<i', placed_cie, 19, PERSONALITY-(CIE+19))
    struct.pack_into('<ii', placed_fde, 4, fde+4-CIE, a-(fde+8))
    struct.pack_into('<i', placed_fde, 17, lsda-(fde+17))
    require(placed_cie == image.read(CIE, len(placed_cie), '.eh_frame') and
            placed_fde == image.read(fde, len(placed_fde), '.eh_frame'), 'frame bytes')
    return dict(cie=CIE, object_cie=eh[cf:cend].hex(), placed_cie=placed_cie.hex(),
                fde=fde, object_fde=eh[off:end].hex(), placed_fde=placed_fde.hex(),
                lsda=lsda, lsda_anchor=neighbor, lsda_anchor_va=prev['lsda_va'],
                lsda_hex=table.hex(), sites=want['sites'], filters=want['filters'])


class Proof:
    def __init__(self, image, target):
        self.image, self.target = image, target
        self.elf = ELFFile(io.BytesIO(image.data))
        self.ro = self.elf.get_section_by_name('.rodata')
        self.literals = self.ro.data()
        self.used, self.witnesses = {}, {}
        self.link = image.relative

    def json(self, path):
        data = path.read_bytes()
        self.used[str(path)] = digest(data)
        return json.loads(data)

    def prior(self, packet, a):
        root = WORK / ('RE-009-node115-' + packet)
        doc = self.json(root / 'records.json')
        require(doc['target_sha256'] == SHA, packet)
        row, = [r for r in doc['records'] if r['start'] == a]
        path = root / ('bodies.bin' if packet == 'abci-config-readers' else 'rebuilt.hex')
        data = path.read_bytes()
        self.used[str(path)] = digest(data)
        if path.suffix == '.hex':
            data = bytes.fromhex(data.decode())
        code = self.witness(a)
        start = row['source_offset']
        raw = data[start:start+len(code)]
        require(digest(raw) == row['source_body_sha256'] and digest(code) == row['target_body_sha256']
                and equivalent(raw, code, row['relocations']), f'prior {a:#x}')
        self.witnesses[hex(a)].update(source=str(path), symbol=row.get('symbol'),
                                      template_sha256=digest(raw))
        return row

    def witness(self, a):
        require(a not in (LOAD, HEIGHT, SAVE, RESTORE), 'non-disjoint witness')
        code = self.image.read(a, self.image.fdes[a]-a, '.text')
        self.witnesses.setdefault(hex(a), dict(size=len(code), sha256=digest(code)))
        return code

    def ref(self, a, offset):
        code = self.witness(a)
        cs = Cs(CS_ARCH_X86, CS_MODE_64)
        cs.detail = True
        hit, = [i for i in cs.disasm(code, a) if i.address + i.size == a+offset+4]
        require((hit.disp_size == 4 and hit.disp_offset+4 == hit.size)
                or (hit.imm_size == 4 and hit.imm_offset+4 == hit.size),
                f'witness operand {a:#x}+{offset} {hit.mnemonic} {hit.op_str}')
        dest = a + offset + 4 + i32(code, offset)
        self.witnesses[hex(a)].setdefault('fields', {})[hex(offset)] = dict(
            op=hit.mnemonic, instruction=hit.address, bytes=hit.bytes.hex(), destination=dest)
        return dest

    def unique(self, literal):
        require(self.literals.count(literal) == 1, f'ambiguous literal {literal}')
        return self.ro['sh_addr'] + self.literals.index(literal)

    def slot(self, dest):
        entry, = [k for k, v in self.link.items() if v == dest]
        return entry

    def candidates(self, raw, fields):
        return [a for a, end in self.image.fdes.items()
                if end-a == len(raw) and a not in (LOAD, HEIGHT, SAVE, RESTORE)
                and equivalent(raw, self.image.read(a, len(raw), '.text'), list(fields.values()))]

    def evaluate(self, c, a, inherited):
        size = self.image.fdes[a]-a
        f = c.find(a, size)
        raw, fields = c.extract(f)
        row = dict(start=a, end=a+size, symbol=f[1][0], raw=raw.hex(), object_sha256=digest(raw),
                   metadata=metadata(f, self.image, self.target, a))
        if a == HEIGHT:
            proof = self.json(inherited)
            require(proof['target_sha256'] == SHA and proof['original_hex'] == raw.hex()
                    and proof['caller']['start'] == a, 'pair-a inputs')
            for x in proof['old_fields']:
                assign(fields, x['offset'], int(x['predicted_va'], 16), 'pair-a inherited Wave 4')
            for x in proof['resolved']:
                assign(fields, x['offset'], int(x['operand'], 16), 'pair-a prior resolution')
            require(placed(a, raw, fields.values()) == bytes.fromhex(proof['placed_hex']), 'pair-a')
        else:
            wave = self.json(WAVE/'comparison.json')
            record, = [r for r in wave['records'] if r['start'] == (SAVE if a == LOAD else a)]
            require(wave['target_sha256'] == SHA and record['prior_source_body_sha256'] == digest(raw),
                    'raw Wave 4 input')
            for item in record['placed']:
                k = item['offset']
                require(item['kind'] == fields[k]['kind'] and item['addend'] == fields[k]['addend']
                        and item['symbol'] == fields[k]['symbol'], 'Wave 4 source role')
                assign(fields, k, int(item['predicted_va'], 16), 'Wave 4 ' + item['basis'])
            require({k for k, field in fields.items() if 'basis' not in field}
                    == {r['offset'] for r in record['relocations']}, 'residual field set')
            if a == RESTORE:
                self.restore(c, f, fields, row)
            else:
                self.errors(c, f, fields, row, a)
        missing = [x for x in fields.values() if 'symbol_va' not in x]
        require(not missing, f'missing bindings {missing}')
        final = placed(a, raw, fields.values())
        code = self.image.read(a, size, '.text')
        stats = byte_progress.compare(raw, code, list(fields.values()))
        require(stats['relocation_qualified'] and code == final, f'placement {a:#x} ' +
                str([i for i in range(size) if code[i] != final[i]][:20]))
        for k in fields:
            bad = bytearray(final)
            struct.pack_into('<i', bad, k, i32(final, k) + 1)
            require(bad != code and equivalent(raw, bad, list(fields.values())), 'shifted binding')
        for k in range(size):
            bad = bytearray(final)
            bad[k] ^= 1
            require(bad != code, 'bit corruption')
        row.update(stats)
        row.update(fields=list(fields.values()), placed_sha256=digest(final), residual=[])
        if a != HEIGHT:
            row['same_build_helpers'] = self.helpers(c, a, fields)
        return row, final

    def helpers(self, c, start, fields):
        # A placed edge may be right even when ThinLTO has produced a
        # different helper body. Keep the failed instantiations visible.
        qualified = (19,) if start != RESTORE else (75, 314, 490, 1388)
        rejected = (114,) if start != RESTORE else (447, 675, 1456, 1957, 2416)
        results = []
        for k in qualified + rejected:
            sym = fields[k]['symbol'].removeprefix('.text.').removeprefix('unlikely.')
            f, = [f for f in c.funcs if sym in f[1]]
            raw, rels = c.extract(f)
            addr = fields[k]['symbol_va']
            code = self.image.read(addr, self.image.fdes[addr]-addr, '.text')
            mask = {i for off in rels for i in range(off, off+4)}
            diffs = [i for i, (a, b) in enumerate(zip(raw, code)) if a != b and i not in mask]
            matched = len(raw) == len(code) and not diffs
            require(matched == (k in qualified), f'helper comparison at {start:#x}+{k}')
            results.append(dict(offset=k, destination=addr, object_size=len(raw), target_size=len(code),
                                object_sha256=digest(raw), target_sha256=digest(code),
                                non_relocation_differences=diffs, matched=matched))
        return results

    def errors(self, c, f, fields, row, a):
        sibling = READ if a == LOAD else RMP
        helper = c.find(sibling, self.image.fdes[sibling] - sibling)
        raw, refs = c.extract(helper)
        require(equivalent(raw, self.witness(sibling), list(refs.values())), 'sibling diagnostic')
        for k, off in zip((19, 61, 114), (18, 62, 75) if a == LOAD else (18, 57, 123)):
            require(fields[k]['symbol'] == refs[off]['symbol'], 'sibling symbol')
            assign(fields, k, self.ref(sibling, off), f'compiler sibling {sibling:#x}+{off:#x}')
        self.prior('abci-config-readers', 0x26a41c0)
        slot = self.ref(0x26a41c0, 39)
        require(self.link[slot] == 0x5c54b60 and 'serde_json..error..Error' in fields[39]['symbol'],
                'serde_json Display')
        assign(fields, 39, slot, 'config reader 0x26a41c0+39')
        literal = (b'\x16serde_json::from_str: ' if a == LOAD else b'\x06savep ') + b'\xc0\x02: \xc0\0'
        require(data_at(c, f, 51).startswith(literal), 'diagnostic text')
        assign(fields, 51, self.unique(literal), 'unique compiler literal')
        row['literal'] = literal.hex()
        # The 103-byte destructor and its I/O drop child constrain the copy.
        self.prior('checkpoint-savep', JSON_DROP)
        drop = c.find(JSON_DROP, 103)
        body, sites = c.extract(drop)
        require('serde_json..error..Error' in fields[179]['symbol'] and
                drop[1][0] in fields[179]['symbol'] and
                equivalent(body, self.witness(JSON_DROP), list(sites.values())) and
                self.ref(JSON_DROP, 49) == fields[114]['symbol_va'], 'error drop graph')
        variants = self.candidates(body, sites)
        hits = [v for v in variants if self.ref(v, 49) == fields[114]['symbol_va']]
        require(len(variants) == 7 and hits == [JSON_DROP], 'ambiguous JSON drop')
        row['json_drop_candidates'] = variants
        assign(fields, 179, hits[0], 'serde_json destructor with same I/O child')
        self.prior('checkpoint-savep', 0x43034f0)
        require(fields[61]['symbol_va'] == 0x43034f0, 'anyhow report')
        if a == LOAD:
            report = c.find(0x43034f0, 58)
            b, r = c.extract(report)
            require(equivalent(b, self.witness(0x43034f0), list(r.values())), 'report template')
            require('6string' in fields[19]['symbol'], 'String formatter')
            require(self.ref(0x422e410, 81) == self.ref(0x422e730, 94)
                    == fields[19]['symbol_va'], 'caller path formatter')
        else:
            require('$RF$T' in fields[19]['symbol'], 'borrowed display')
        fmt = self.witness(fields[19]['symbol_va'])
        require(len(fmt) == (20 if a == LOAD else 19) and
                self.ref(fields[19]['symbol_va'], len(fmt)-4) == 0x64df720, 'path formatter')

    def restore(self, c, f, fields, row):
        # These prior records contain the compiler bodies for *disjoint* functions.
        # Their .text operands are read independently and their extents are verified.
        pre, guard, snap = 0x38b3830, 0x44699c0, 0x38c2580
        for who, start in [('db-shard-guards', guard), ('evm-restore-preflight', pre),
                           ('current-evm-snapshot', snap), ('checkpoint-home-display', 0x59ff960),
                           ('checkpoint-home-display', 0x44dbed0), ('restore-height', 0x43cd590),
                           ('restore-height', 0x46dd7f0), ('db-shard-guards', 0x1696b90),
                           ('checkpoint-parent', 0x1500b90), ('restore-mode-dispatch', 0x44e4920),
                           ('restore-mode-dispatch', 0x44e0800)]:
            self.prior(who, start)
        by_role = [
            ((75,), guard, 59, 'Display'), ((87,), guard, 71, 'data.rel.ro'),
            ((94,), guard, 78, 'anon'), ((207,), pre, 141, 'is_dir'),
            ((314, 609, 918, 1008, 1225), snap, 53, 'Display'),
            ((331, 626, 1242), pre, 202, 'RocksDbShard'),
            ((343, 524, 638, 1254, 1400), pre, 214, 'anon'),
            ((512,), 0x59ff960, 104, 'num3impy'), ((694, 968), 0x422e730, 64, 'is_file'),
            ((823,), 0x4468b70, 82, 'data.rel.ro'), ((832,), 0x4468b70, 91, 'touch'),
            ((1594,), guard, 302, 'rodata'), ((1601,), guard, 309, 'data.rel.ro'),
            ((1608,), guard, 316, 'data.rel.ro'), ((1660, 1766, 1872), pre, 472, 'data.rel.ro'),
            ((1667, 1773, 1879), pre, 479, 'data.rel.ro'),
            ((1700, 1806, 1912, 1969), 0x446af70, 195, 'rodata'),
        ]
        for offsets, witness, source, tag in by_role:
            dest = self.ref(witness, source)
            for k in offsets:
                assign(fields, k, dest, f'xref {witness:#x}+{source:#x}', tag)
        assign(fields, 2416, self.owner, 'nearest Owned destructor with same map drop', 'Owned')
        require(self.ref(0x4468e30, 1144) == fields[694]['symbol_va'] and
                self.ref(0x4468e30, 1223) == 0x1696b90, 'marker predicate')
        extra = [((447,), 0x4468e30, 35, 0x44dbed0, 'Display'),
                 ((490, 1364), 0x4468b70, 15, 0x43cd590, 'string'),
                 ((675, 806), 0x4468e30, 1223, 0x1696b90, 'marker'),
                 ((1388,), RMP, 18, 0x46dd7f0, 'Display'),
                 ((1957,), 0x1505de0, 299, 0x1500b90, 'ensure')]
        for offsets, start, off, expected, tag in extra:
            dest = self.ref(start, off)
            require(dest == expected, f'role witness {start:#x}+{off}')
            for k in offsets:
                assign(fields, k, dest, f'role and xref {start:#x}+{off:#x}', tag)
        assign(fields, 1456, HEIGHT, 'independently placed height writer', 'write_height')
        # Both copy paths have a unique dynamic slot. The body evidence for the
        # callees is partial, independently of whether the GOT address is correct.
        old = self.json(WORK/'RE-009-node115-restore-directory-copy/records.json')
        obs = old['observations'][str(0x15028f0)]
        require(obs['sha256'] == digest(self.witness(0x15028f0)) and
                self.ref(0x15028f0, 50) == fields[207]['symbol_va'], 'directory copy gate')
        file = self.json(WORK/'RE-009-i3910-copy-file/records.json')['records'][0]
        require(file['start'] == 0x1505de0 and
                file['target_body_sha256'] == digest(self.witness(0x1505de0)) and
                self.ref(0x1505de0, 38) == fields[694]['symbol_va'], 'file copy gate')
        for k in (411, 766, 1314):
            assign(fields, k, self.slot(0x15028f0), 'directory copy unique GOT', '4copy')
        assign(fields, 1068, self.slot(0x1505de0), 'file copy unique GOT', '9copy_file')
        mode = self.ref(pre, 448)
        require(self.ref(pre, 465) == mode+24 and self.link[mode] == 0x1568de0, 'mode and state')
        for k in (161, 872, 1494, 1636, 1653, 1742, 1759, 1848, 1865):
            assign(fields, k, mode, 'preflight LazyLock base', 'BUILD_MODE')
        for k in (459, 930, 1020):
            text = b'\xc0\x0b/checkpoint\0' if k == 459 else b'\xc0\x0f/lt_hashes.json\0'
            assign(fields, k, self.unique(text), 'unique literal', 'anon')
        texts = [(94, b'\xc0\0'), (459, b'\xc0\x0b/checkpoint\0'),
                 (1594, b'a Display implementation returned an error unexpectedly')]
        texts += [(k, b'\xc0\x0f/lt_hashes.json\0') for k in (930, 1020)]
        texts += [(k, b'\xc0\x01/\xc0\0') for k in (343, 524, 638, 1254, 1400)]
        texts += [(k, b'called `Result::unwrap()` on an `Err` value') for k in (1700, 1806, 1912, 1969)]
        for k, literal in texts:
            require(data_at(c, f, k).startswith(literal) and
                    self.image.read(fields[k]['symbol_va'], len(literal), '.rodata') == literal,
                    f'literal {k}')
        row['literals'] = {str(k): text.hex() for k, text in texts}
        self.tables(c, f, fields, row, mode)

    def cleanup(self, c):
        prior = self.prior('restore-mode-dispatch', 0x3932230)
        require('BTreeMap' in prior['symbol'] and self.ref(0x3932230, 196) == 0x38f40d0,
                'owned map destructor')
        f, = [f for f in c.funcs if 'drop_in_place$LT$hub_ownership..Owned$LT$hub_ownership..EvmHome'
              in f[1][0] and f[-1] == 40]
        body, refs = c.extract(f)
        require('BTreeMap' in refs[36]['symbol'] and '_rjem_sdallocx' in refs[23]['symbol'],
                'owned destructor compiler graph')
        candidates = self.candidates(body, refs)
        compatible = [v for v in candidates if self.ref(v, 36) == 0x3932230
                      and self.ref(v, 23) == 0x64df4a0]
        require(len(candidates) == 68 and set(compatible) == {0x3d13a40, 0x44e4920},
                'owned descriptor candidate set')
        self.owner = min(compatible, key=lambda x: abs(x-RESTORE))
        return dict(template=body.hex(), fields=list(refs.values()), compatible=compatible,
                    selected=self.owner, candidates=candidates)

    def tables(self, c, f, fields, row, mode):
        leaf = b'cp_checkpoint_height'
        anchor = self.slot(self.unique(leaf))
        require(self.image.read(anchor, 16, '.data.rel.ro') == struct.pack('<QQ', 0, len(leaf))
                == data_at(c, f, 1376) and nested(c, f, 1376, len(leaf)) == leaf,
                'checkpoint leaf reference')
        assign(fields, 1376, anchor, 'unique relocated checkpoint leaf')
        # Traverse the compiler's adjacent Location records in section order,
        # skipping the touch call's out-of-line library Location. The leaf
        # reference supplies the only base. No linked restore operand is used.
        seq = [1983, 1376, 1445, 382, 1714, 743, 1820, 823, 1053, 1926]
        order = [int(fields[k]['symbol'].split('.')[-1]) for k in seq]
        require(order == list(range(order[0], order[0] + len(order))), 'compiler Location order')
        addr = anchor - 24
        for k in seq:
            if k == 823:
                continue
            if k != 1376:
                assign(fields, k, addr, 'Location order anchored by checkpoint leaf', 'data.rel.ro')
            addr += len(data_at(c, f, k))
        require(fields[1293]['symbol'] == fields[382]['symbol'], 'shared directory copy location')
        assign(fields, 1293, fields[382]['symbol_va'], 'shared compiler Location at +382')
        locations = {}
        for k in [i for i in seq if i != 1376] + [1608, 1667]:
            base = fields[k]['symbol_va']
            _, n, line, col = struct.unpack('<QQII', self.image.read(base, 24, '.data.rel.ro'))
            path = self.image.read(self.link[base], n, '.rodata').decode()
            raw = data_at(c, f, k)
            _, n2, line2, col2 = struct.unpack('<QQII', raw)
            file = nested(c, f, k, n2).decode()
            if k in (1608, 1667):
                require(file == path and raw == self.image.read(base, 24, '.data.rel.ro'), 'Rust location')
            else:
                require(path == ('base/src/fu.rs' if k == 823 else 'db/src/db_home.rs')
                        and file == 'hub.rs', 'application location')
            locations[str(k)] = dict(compiler=[file, line2, col2], target=[path, line, col])
        row['locations'] = locations
        # Locate the error table independently by its eight-byte destructor.
        error = fields[1601]['symbol_va'] + len(data_at(c, f, 1601))
        require(error == self.slot(0x44e0800), 'debug tables adjacency')
        for k in (1707, 1813, 1919, 1976):
            assign(fields, k, error, 'adjacent debug table with unique RELATIVE to anyhow error drop', 'data.rel.ro')
        tables = {}
        for k, dests in [(87, {0: 0x44e1160, 24: 0x43cd070, 32: 0x43ccf60, 40: 0x44dcd70}),
                         (1601, {24: 0x43ccf40}), (1707, {0: 0x44e0800, 24: 0x1457040}),
                         (1660, {24: 0x1568980, 32: 0x155fd80}), (161, {0: 0x1568de0})]:
            loc = fields[k]['symbol_va']
            section = '.data' if loc == mode else '.data.rel.ro'
            o, sh, v = data_section(c, f, k)
            raw = o.section(sh)[v:]
            require(raw == self.image.read(loc, len(raw), section), f'input section {k}')
            refs = o.relocations(sh)
            require(set(refs) == set(dests), 'table slots')
            rows = []
            for off, (kind, idx, add) in refs.items():
                key, _, key_sh, _, _ = o.syms[idx]
                sym = o.text(key) or ELFFile(io.BytesIO(o.data)).get_section(key_sh).name
                require((kind, add) == (1, 0) and self.link[loc+off] == dests[off], 'dynamic table')
                rows.append(dict(offset=off, symbol=sym, destination=dests[off]))
            tables[hex(loc)] = dict(raw=raw.hex(), slots=rows)
        row['tables'] = tables


def assign(fields, k, addr, basis, role=''):
    f = fields[k]
    require('basis' not in f and role in f['symbol'], f'field binding {k}')
    f.update(symbol_va=addr, basis=basis)


def data_section(c, f, k):
    o, _, sh, pos, _ = f
    kind, idx, _ = o.relocations(sh)[pos+k]
    require(kind == 2, 'PC32 data')
    return c.section(o, idx)


def data_at(c, f, k):
    o, sh, pos = data_section(c, f, k)
    return o.section(sh)[pos:]


def nested(c, f, k, length):
    o, sh, pos = data_section(c, f, k)
    kind, idx, add = o.relocations(sh)[pos]
    require(kind == 1, 'data pointer')
    child, n, v = c.section(o, idx)
    return child.section(n)[v+add:v+add+length]


def controls(rows, blob, image):
    # Exchange the operands that tell the two 197-byte diagnostic twins apart.
    # Masked comparison accepts each wrong binding. The placed result must fail.
    records = {r['start']: r for r in rows}
    def at(a, k):
        return next(x['symbol_va'] for x in records[a]['fields'] if x['offset'] == k)

    rejects = []
    for a, k, other in [(LOAD, 19, at(SAVE, 19)), (LOAD, 51, at(SAVE, 51)),
                        (SAVE, 19, at(LOAD, 19)), (SAVE, 51, at(LOAD, 51)),
                        (RESTORE, 2416, 0x3d13a40), (RESTORE, 411, at(RESTORE, 1068)),
                        (RESTORE, 1053, at(RESTORE, 1926)),
                        (RESTORE, 1707, at(RESTORE, 1601))]:
        r = records[a]
        raw = bytes.fromhex(r['raw'])
        fields = [dict(x, symbol_va=other) if x['offset'] == k else x for x in r['fields']]
        actual = image.read(a, len(raw), '.text')
        wrong = placed(a, raw, fields)
        require(equivalent(wrong, actual, fields) and wrong != actual, 'alternative destination')
        rejects.append(dict(start=a, offset=k, alternate=other,
                            mismatches=[i for i in range(len(raw)) if wrong[i] != actual[i]]))
    # The two LSDA payloads coincide. The typed FDE's LSDA field must still differ.
    a, b = (records[k]['metadata'] for k in (LOAD, SAVE))
    require(a['lsda_hex'] == b['lsda_hex'] and a['lsda'] != b['lsda'], 'LSDA twins')
    for own, other in ((a, b), (b, a)):
        wrong = bytearray.fromhex(own['placed_fde'])
        struct.pack_into('<i', wrong, 17, other['lsda']-own['fde']-17)
        require(image.read(own['fde'], len(wrong), '.eh_frame') != wrong, 'LSDA substitution')
    count = 0
    for item in rows:
        m = item['metadata']
        for name, key, section in [('fde', 'placed_fde', '.eh_frame'),
                                   ('lsda', 'lsda_hex', '.gcc_except_table'),
                                   ('cie', 'placed_cie', '.eh_frame')]:
            if name == 'cie' and item['start'] != LOAD:
                continue
            raw = bytes.fromhex(m[key])
            original = image.read(m[name], len(raw), section)
            for pos in range(len(raw)):
                changed = bytearray(raw)
                changed[pos] ^= 1
                require(changed != original, 'unwind corruption')
                count += 1
    return dict(alternatives=rejects, lsda_swaps=2, unwind_bit_flips=count,
                code_bit_flips=len(blob), shifted_fields=sum(len(r['fields']) for r in rows))


def compare(path, image, target):
    p = Proof(image, target)
    require(p.slot(0x5cad7b0) == PERSONALITY, 'unique personality slot')
    copy16 = Corpus(path/'copy16')
    cleanup = p.cleanup(copy16)
    small = Corpus(path/'copy2')
    save = Corpus(path/'save')
    load = Corpus(path/'json')
    rows, blob = [], bytearray()
    for a, corpus in [(LOAD, load), (HEIGHT, save), (SAVE, save), (RESTORE, small)]:
        row, final = p.evaluate(corpus, a, WORK/'RE-009-node115-i3910-pair-a/records.json')
        row.update(source_offset=len(blob))
        rows.append(row)
        blob.extend(final)
    callers = []
    for a, edges in DIRECT.items():
        for start, site in edges:
            require(direct(image, start, a, 1) == [site], 'caller')
            callers.append(dict(start=start, call=site, destination=a))
    require(direct(image, RESTORE, HEIGHT, 1) == [0x446878f]
            and direct(image, HEIGHT, SAVE, 1) == [0x422f606], 'placed call chain')
    # Preserve the previous failure. These code bytes match, but the 16-CGU
    # restore FDE carries four extra DW_CFA_nop bytes, even before linking.
    other = copy16.find(RESTORE, image.fdes[RESTORE]-RESTORE)
    body, _ = copy16.extract(other)
    frame = other[0].frame(*other[2:4])
    want = target.frame(RESTORE)
    require(rows[-1]['raw'] == body.hex() and unwind.differences(frame, want) == ['cfa']
            and frame['cfa'] == want['cfa'] + bytes(4), 'negative control for CGU count')
    failures = dict(copy16_cfa=frame['cfa'].hex(), copy2_cfa=want['cfa'].hex())
    checks = controls(rows, blob, image)
    # Include exact source and tool inputs without recording local file names.
    for src in SOURCES:
        root = WORK/('RE-009-node115-' + src)
        for pattern in ('*.rs', 'Cargo.lock', 'Cargo.toml'):
            for item in sorted(root.glob(pattern)):
                p.used[str(item)] = digest(item.read_bytes())
    for item in ('load.rs', 'build.sh'):
        p.used[item] = digest((HERE/item).read_bytes())
    return dict(target_sha256=SHA, records=rows, inputs=p.used, witnesses=p.witnesses,
                callers=callers, cleanup=cleanup, controls=checks, negative=failures,
                placed_sha256=digest(blob), plt=check_plt(image)), bytes(blob)


def comparable(document):
    # All raw symbols and the object's CIE back-reference are retained in
    # records.json. Distinct checkout roots can change crate IDs, private
    # labels and the offset of the *source* CIE within its object. Compare
    # those via a bijective alias map and the already checked CIE contents.
    # Never transform any code, placed frame, LSDA or table bytes.
    names = {}

    def walk(value):
        if isinstance(value, list):
            return [walk(x) for x in value]
        if not isinstance(value, dict):
            return value
        result = {}
        for key, item in sorted(value.items()):
            if key == 'symbol' and item:
                label = re.sub(r'17h[0-9a-f]{16}E', '17hE', item)
                label = re.sub(r'anon\.[0-9a-f]{32}\.\d+', 'anon', label)
                label = re.sub(r'\.llvm\.\d+', '.llvm', label)
                result[key] = (label, names.setdefault(item, len(names)))
            elif key == 'object_fde':
                result[key] = item[:8] + item[16:]
            else:
                result[key] = walk(item)
        return result

    return walk(json.loads(json.dumps(document, sort_keys=True)))


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('first', type=Path)
    cli.add_argument('second', type=Path)
    cli.add_argument('--write', action='store_true')
    args = cli.parse_args()
    require(not args.first.samefile(args.second), 'distinct build directories')
    image = readers.Image()
    require(SHA == readers.SHA == digest(image.data), 'node #115')
    target = unwind.load_target()
    doc, blob = compare(args.first, image, target)
    other, other_blob = compare(args.second, image, target)
    require(blob == other_blob and comparable(doc) == comparable(other), 'independent rebuild')
    report, data = HERE/'records.json', HERE/'placed.bin'
    if args.write:
        require(doc == other, 'write requires two identical builds')
        report.write_text(json.dumps(doc, indent=2, sort_keys=True) + '\n')
        data.write_bytes(blob)
    require(report.is_file() and comparable(json.loads(report.read_bytes())) == comparable(doc)
            and data.read_bytes() == blob, 'records and placed bytes replay')
    print('Raw object records identical across builds', doc == other)
    print('Compiler and target code, unwind and field evidence agree after object label comparison')
    print('RE-009 #3910 node #115', SHA)
    for r in doc['records']:
        m = r['metadata']
        print(f"{r['start']:#x}..{r['end']:#x} raw={r['raw_equal_bytes']}/{r['bytes']} "
              f"outside={r['non_relocation_bytes']} fields={len(r['fields'])} "
              f"placed={r['bytes']}/{r['bytes']} residual={r['residual']} "
              f"FDE={m['fde']:#x}+{len(m['placed_fde'])//2} "
              f"LSDA={m['lsda']:#x}+{len(m['lsda_hex'])//2}")
    z = doc['controls']
    print('rejected alternate destinations', len(z['alternatives']), 'LSDA swaps', z['lsda_swaps'],
          'code bit flips', z['code_bit_flips'], 'shifted fields', z['shifted_fields'],
          'unwind bit flips', z['unwind_bit_flips'])
    print('rejected 16-CGU restore FDE (4 additional DW_CFA_nop bytes)')
    print('two placed outputs identical, bytes', len(blob), digest(blob))


if __name__ == '__main__':
    main()
