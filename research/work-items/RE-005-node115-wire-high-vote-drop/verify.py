"""Static vote-drop replay. The only executables invoked are build tools."""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare, require, summarize
from fde_extents import eh_frame_records

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
FLOOR = 0x43055b0
# Vote drop, incoming rel32 opcode, nested outcome drop. All are ELF VAs.
CASES = {
    'default': [(0x46ee610, 0x47304ee, 0x46edf20), (0x4dfaa10, 0x4d59bf5, 0x4dfa0f0),
                (0x50f1e70, 0x50f1311, 0x50f1840), (0x53dccf0, 0x53dbfd1, 0x53dc6c0)],
    'settlement': [(0x4c34ad0, 0x4c30484, 0x4c340e0)],
    'question': [(0x563cb50, 0x54cadaa, 0x563c200)],
}
VOTE = 'vote_global..ValidatorL1VoteAction'
OUTCOME = 'outcome..OutcomeDeployOperation'
SDALLOC = '_rjem_sdallocx'
TARGET = 'x86_64-unknown-linux-gnu'


def sha(data):
    return hashlib.sha256(data).hexdigest()


def dest(body, base, offset):
    if isinstance(offset, bool) or not 0 <= offset <= len(body) - 4:
        raise ValueError("field offset out of range")
    return base + offset + 4 + struct.unpack_from('<i', body, offset)[0]


def check_fields(body, fields):
    require(len(body) == 82, 'vote extent')
    expected = [(42, 2, b'\x48\x8d\x0d'), (72, 9, b'\xff\x25'), (78, 4, b'\xe9')]
    require(len(fields) == len(expected), 'vote field count')
    for r, (o, kind, opcode) in zip(fields, expected):
        require((r['offset'], r['kind'], r['width']) == (o, kind, 4), 'vote field kind')
        require(body[o-len(opcode):o] == opcode, 'vote field encoding')


def equal_code(source, target, fields):
    result = compare(source, target, fields)
    require(result['relocation_qualified'], 'non-relocation difference')
    return result


class Image:
    def __init__(self, data, node=False):
        from elftools.elf.elffile import ELFFile
        self.data = data
        self.elf = ELFFile(io.BytesIO(data))
        self.sections = {s.name: s for s in self.elf.iter_sections()}
        self.frames = {r['start']: r for r in eh_frame_records(data)[1]
                       if not node or r['start'] >= FLOOR}
        self.got = {p: a for p, info, a in struct.iter_unpack('<QQq', self.sections['.rela.dyn'].data())
                    if info == 8}
        self.plt = {}
        for r in self.sections['.rela.plt'].iter_relocations():
            if r['r_info_type'] == 7:
                self.plt[r['r_offset']] = self.sections['.dynsym'].get_symbol(r['r_info_sym']).name
        if not node:
            self.symtab = self.sections['.symtab']
            self.symbols = {s['st_value']: s for s in self.symtab.iter_symbols()
                            if s['st_info']['type'] == 'STT_FUNC' and s['st_size']}
            self.rela = {r['r_offset']: r for r in self.sections['.rela.text'].iter_relocations()}
            self.words = {r['r_offset']: r for r in self.sections['.rela.rodata'].iter_relocations()}

    def at(self, va, size, name):
        s = self.sections[name]
        delta = va - s['sh_addr']
        require(0 <= delta <= s['sh_size'] - size, f'{va:#x} outside {name}')
        p = s['sh_offset'] + delta
        return self.data[p:p+size]

    def function(self, name):
        matches = [a for a, s in self.symbols.items() if name in s.name]
        require(len(matches) == 1, 'ambiguous symbol ' + name)
        return matches[0]

    def body(self, a):
        size = self.frames[a]['end'] - a
        if hasattr(self, 'symbols'):
            require(self.symbols[a]['st_size'] == size, 'STT_FUNC/FDE size')
        return self.at(a, size, '.text')

    def unwind(self, a):
        f = self.frames[a]
        def record(p):
            length, = struct.unpack('<I', self.at(p, 4, '.eh_frame'))
            return self.at(p, 4 + length, '.eh_frame')
        cie, frame = record(f['cie']), record(f['fde'])
        lsda = b''
        if f['lsda'] is not None:
            require(cie[9:15] == b'zPLR\0\x01' and frame[16] == 4, 'CIE augmentation')
            cie = cie[:19] + cie[23:]  # personality slot address
            p = f['lsda']
            hdr = self.at(p, 3, '.gcc_except_table')
            require(hdr[:2] == b'\xff\x9b' and hdr[2] < 128, 'LSDA type table')
            lsda = self.at(p, 3 + hdr[2], '.gcc_except_table')
        return dict(cie=cie.hex(), cfi=frame[17+frame[16]:].hex(), lsda=lsda.hex())

    def fields(self, a):
        result = []
        for o in range(len(self.body(a))):
            r = self.rela.get(a+o)
            if r is not None:
                s = self.symtab.get_symbol(r['r_info_sym'])
                result.append(dict(offset=o, width=4, kind=r['r_info_type'], addend=r['r_addend'],
                                   symbol=s.name, value=s['st_value']))
        return result

    def table(self, address, a, count):
        raw = self.at(address, 4*count, '.rodata')
        jumps = [address + d - a for d, in struct.iter_unpack('<i', raw)]
        for i, j in enumerate(jumps):
            require(0 <= j < self.frames[a]['end']-a, 'switch exits function')
            if hasattr(self, 'words'):
                r = self.words[address + 4*i]
                s = self.symtab.get_symbol(r['r_info_sym'])
                require(r['r_info_type'] == 2 and s['st_value'] + r['r_addend'] - 4*i == a+j,
                        'switch relocation')
        return jumps

    def resume(self, p):
        stub = self.at(p, 6, '.plt')
        require(stub[:2] == b'\xff\x25' and self.plt[dest(stub,p,2)] == '_Unwind_Resume',
                'unwind jump slot')


def callee(src, node, s, t):
    x, y = src.body(s), node.body(t)
    fields = src.fields(s)
    if src.symbols[s].name == SDALLOC:
        # Both inputs have already undergone IE-to-LE relaxation. The
        # catalogue comparator expects an unrelaxed object for kind 22.
        require(x[44:47] == y[44:47] == b'\x49\xc7\xc0', 'TLS immediate')
        masks = {i for r in fields for i in range(r['offset'], r['offset']+4)}
        require(len(x) == len(y) == 165 and all(i in masks or a == b
                for i,(a,b) in enumerate(zip(x,y))), 'sdallocx code')
        stats = dict(equal_non_relocation_bytes=len(x)-len(masks))
    else:
        stats = equal_code(x, y, fields)
    return dict(compiled=s, target=t, symbol=src.symbols[s].name, size=len(x),
                source_sha256=sha(x), target_sha256=sha(y),
                masks=[[r['offset'], r['kind']] for r in fields],
                equal_non_relocation_bytes=stats['equal_non_relocation_bytes'])


def prove(src, node, s, t, vote, expected=None):
    x, y = src.body(s), node.body(t)
    fields = src.fields(s)
    if vote:
        check_fields(x, fields)
        check_fields(y, fields)
    stats = equal_code(x, y, fields)
    unwind = src.unwind(s)
    require(unwind == node.unwind(t), 'unwind mismatch')
    links = []
    for r in fields:
        o, k = r['offset'], r['kind']
        u, v = dest(x,s,o), dest(y,t,o)
        info = dict(offset=o, compiled=u, target=v)
        if k == 2:
            require(x[o-3:o] == y[o-3:o] == b'\x48\x8d\x0d', 'PC32 LEA')
            require(u == r['value'] + r['addend'] + 4, 'LEA destination')
            n = 6 if vote else 12
            jumps = src.table(u, s, n)
            require(jumps == node.table(v,t,n), 'switch targets')
            if vote:
                require(jumps == [55,76,55,55,55,77], 'vote switch')
            info['cases'] = jumps
        elif k == 9:
            require(x[o-2:o] == y[o-2:o] and x[o-2:o] in (b'\xff\x25', b'\xff\x15', b'\x8b\x2d'),
                    'GOT instruction')
            for image, p in ((src,u), (node,v)):
                image.at(p, 8, '.got')
            require(r['addend'] == -4 and src.got.get(u) == r['value'], 'compiled GOT')
            if r['symbol'] == SDALLOC:
                require(v == 0x64df4a0 and node.got[v] == 0x635de30, 'sdallocx GOT')
                info['binding'] = SDALLOC
            else:
                require(not vote and r['symbol'].endswith('panic_in_cleanup') and
                        v == 0x64df4c0 and node.got[v] == 0x1680cab, 'panic GOT')
                info['binding'] = 'panic_in_cleanup'
            info.update(compiled_relative=src.got[u], target_relative=node.got[v])
        elif k == 4:
            require(x[o-1] == y[o-1] and x[o-1] in (0xe8,0xe9), 'PLT32 branch')
            if r['symbol'] == '_Unwind_Resume':
                require(not vote and r['addend'] == -4, 'resume addend')
                src.resume(u)
                node.resume(v)
                info['binding'] = '_Unwind_Resume'
            else:
                require(u == r['value'] + r['addend'] + 4, 'compiled branch')
                if vote:
                    require(u == src.function(OUTCOME) and v == expected, 'wrong outcome callee')
                if v >= FLOOR:
                    info['callee'] = callee(src,node,u,v)
                else:
                    require(t == 0x46edf20, 'out of partition')
                    info['external'] = 'unclaimed second hop below partition'
        else:
            raise ValueError(f'unknown relocation kind {k}')
        links.append(info)
    return dict(start=t, end=t+len(x), source_va=s, symbol=src.symbols[s].name,
                source_body_sha256=sha(x), target_body_sha256=sha(y), relocations=fields,
                destinations=links, unwind=unwind, comparison=stats)


def controls(src, node, a, t):
    s = src.function(VOTE)
    body = src.body(s)
    fields = src.fields(s)
    rejected = []

    def reject(label, fn):
        try:
            fn()
        except ValueError:
            rejected.append(label)
        else:
            raise ValueError('control accepted: ' + label)

    reject('short extent', lambda: check_fields(body[:-1], fields))
    reject('kind swap', lambda: check_fields(body, [dict(fields[0], kind=4), *fields[1:]]))
    reject('opcode mutation', lambda: equal_code(bytes([body[0]^1])+body[1:], node.body(a), fields))
    for image, base, label in [(src,s,'compiled'), (node,a,'node')]:
        # Mutate a private read view. Neither on-disk input nor emitted code changes.
        original = image.at
        table = dest(image.body(base), base, 42)
        for offset, what in [(42,'table reference'), (72,'GOT reference'), (78,'branch'), (None,'table entry')]:
            address = table if offset is None else base+offset

            def changed(p, n, section):
                raw = original(p,n,section)
                if p <= address < p+n:
                    i = address-p
                    return raw[:i] + bytes([raw[i]^1]) + raw[i+1:]
                return raw

            image.at = changed
            try:
                reject(label+' '+what, lambda: prove(src,node,s,a,True,t))
            finally:
                image.at = original
    return rejected


def workspace(path, packet):
    """Keep Cargo path dependency identities relative to the temporary probe."""
    project = path / 'probe'
    if not project.exists():
        project.mkdir()
        (project/'inputs').symlink_to(ROOT/'src', target_is_directory=True)
        (project/'src').symlink_to(packet/'src', target_is_directory=True)
        (project/'Cargo.lock').write_bytes((packet/'Cargo.lock').read_bytes())
        manifest = (packet/'Cargo.toml').read_text()
        manifest = manifest.replace('../../../src/', 'inputs/')
        manifest = manifest.replace('[workspace]', '[workspace]\nexclude = ["inputs"]')
        (project/'Cargo.toml').write_text(manifest)
    return project


def build(directory, feature):
    env = dict(os.environ, CARGO_HOME=str(directory/'home'), CARGO_TARGET_DIR=str(directory/'target'),
               CARGO_INCREMENTAL='0')
    args = ['cargo', '+1.95.0', 'rustc', '--offline', '--locked', '--release', '--target', TARGET]
    if feature != 'default':
        args.extend(['--features',feature])
    args.extend(['--', '-C', 'link-arg=-Wl,--emit-relocs', '-Ccodegen-units=16'])
    print(' '.join(args), flush=True)
    proc = subprocess.run(args,cwd=workspace(directory,HERE),env=env,capture_output=True,text=True)
    if proc.returncode:
        raise SystemExit(proc.stderr)
    return Image((directory/'target'/TARGET/'release'/'wire-high-vote-drop').read_bytes())


def replay(node, directory):
    bodies = bytearray()
    records, checks = [], {}
    for feature, cases in CASES.items():
        src = build(directory,feature)
        vote, outcome = src.function(VOTE), src.function(OUTCOME)
        allocator = callee(src,node,src.function(SDALLOC),0x635de30)
        require(allocator['masks'] == [[36,42],[47,22],[58,42],[161,4]], 'allocator fields')
        checks[feature] = dict(allocator=allocator, controls=controls(src,node,cases[0][0],cases[0][2]))
        print('rejected:', ', '.join(checks[feature]['controls']))
        offset = len(bodies)
        bodies.extend(src.body(vote))
        for a, site, t in cases:
            call = node.at(site,5,'.text')
            require(call[0] in (0xe8,0xe9) and dest(call, site, 1) == a, 'incoming reference')
            owner, = [f for f in node.frames.values() if f['start'] <= site <= f['end']-5]
            r = prove(src,node,vote,a,True,t)
            r.update(build=feature, source_offset=offset, caller=owner['start'], site=site)
            nested = prove(src,node,outcome,t,False)
            records.append(r)
            if t == 0x563c200:
                nested.update(build=feature, source_offset=len(bodies), caller=a, site=a+77)
                bodies.extend(src.body(outcome))
                records.append(nested)
            else:
                r['outcome_check'] = nested
            print(f'{a:#x} -> {t:#x} ({len(src.body(outcome))} B), matched switch, GOT, tail and unwind')
    # Negative: 1061 bytes also pass the immediate comparison. The next
    # RegisterTemplateArgs destructor differs despite having the same extent.
    src = build(directory,'keywords')
    s = src.function(OUTCOME)
    negatives = []
    for t in (0x5956750,0x5b24a50):
        x, y = src.body(s), node.body(t)
        equal_code(x,y,src.fields(s))
        u, v = dest(x,s,0x12d), dest(y,t,0x12d)
        require('RegisterTemplateArgs' in src.symbols[u].name, 'negative symbol')
        result = compare(src.body(u),node.body(v),src.fields(u))
        diffs = result['non_relocation_difference_offsets']
        require(len(src.body(u)) == 644 and diffs, 'negative template control')
        negatives.append(dict(outcome=t, source_template=u, target_template=v,
                              bytes=644, differences=diffs))
        print(f'held {t:#x}: {len(diffs)} template differences')
    summary = summarize([r['comparison'] for r in records])
    print(summary)
    return bytes(bodies), dict(work_item=HERE.name, target_sha256=SHA, checks=checks,
                               records=records, rejected=negatives, summary=summary)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--write',action='store_true',help='save only after independent builds agree')
    args = parser.parse_args()
    version = subprocess.check_output(['rustc','+1.95.0','-V'],text=True).strip()
    require(version == 'rustc 1.95.0 (59807616e 2026-04-14)', 'compiler')
    data = (ROOT/'artifacts/node/115/hl-node').read_bytes()
    require(sha(data) == SHA, 'node digest')
    print(HERE.name, SHA, version)
    node = Image(data,True)
    (ROOT/'work').mkdir(exist_ok=True)
    results = []
    for i in (1,2):
        with tempfile.TemporaryDirectory(dir=ROOT/'work') as d:
            print('clean build',i)
            results.append(replay(node,Path(d)))
    require(results[0] == results[1], 'non-deterministic bodies or records')
    bodies, doc = results[0]
    for name, payload in [('bodies.bin',bodies),('records.json',(json.dumps(doc,indent=1)+'\n').encode())]:
        path = HERE/name
        if args.write:
            path.write_bytes(payload)
        require(path.read_bytes() == payload, 'replay drift: '+name)
        print(name,sha(payload))
    print('PASS two independent offline builds')


if __name__ == '__main__':
    main()
