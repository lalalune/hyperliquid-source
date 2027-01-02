"""RE-009 #3910. Reproduce the complete Rust function and the archive tracker in node #115."""
import argparse
from copy import copy
from difflib import SequenceMatcher
import json
from pathlib import Path
import re

from placement import (Archive, CALLER, PACKETS, END, HERE, SHA, START, Corpus,
                       digest, placed, require, shared)


def instructions(tr, start, code):
    """Keep all operands except immediate control-flow targets and RIP displacements."""
    normalized, operands = [], []
    for i in tr.manual.disasm(code, start):
        op = i.op_str
        if i.disp_size == 4 and 'rip' in op:
            op = re.sub(r'\[rip[^\]]*\]', '[rip]', op)
            operands.append((i.address-start+i.disp_offset, i.address+i.size+i.disp))
        if i.mnemonic.startswith('j') or i.mnemonic == 'call':
            if op.startswith('0x'):
                dest = int(op, 16)
                if not start <= dest < start+len(code):
                    require(i.imm_size == 4, 'external transfer')
                    operands.append((i.address-start+i.imm_offset, dest))
                op = 'addr'
        normalized.append(i.mnemonic+' '+op)
    require(i.address+i.size == start+len(code), 'whole instruction extent')
    return normalized, operands


def redact(image, fill):
    masked = copy(image)
    blob = bytearray(image.data)
    for name, start, size in [('.text', START, END-START), ('.eh_frame', 0x132fd48, 84),
                              ('.gcc_except_table', 0x396118, 76)]:
        section, = [s for s in image.sections if s['name'] == name]
        off = section['offset'] + start - section['address']
        blob[off:off+size] = bytes([fill])*size
    masked.data = bytes(blob)
    require(masked.read(START, END-START, '.text') == bytes([fill])*(END-START), 'redaction')
    return masked


def check_flip(data, expected):
    require(data == expected, 'flip baseline')
    for k in range(len(data)):
        damaged = bytearray(data)
        damaged[k] ^= 1
        require(damaged != expected, 'flip passed')
    return len(data)


def compare(directory, image, target, fill):
    masked = redact(image, fill)
    tr = Archive(masked, None)
    f, src, fields = tr.bind(Corpus(directory/'primary'))
    final = placed(START, src, fields)
    # Withhold the target body through the final placement step.
    code = image.read(START, END-START, '.text')
    require(image.fdes[START] == END and digest(code) ==
            '2b385a1f258c6256ecf0de06dbaf3004c2f8515f970c4e67ecba9e69b034ab79', 'entry body')
    native, edges = instructions(tr, START, code)
    probe, predicted = instructions(tr, START, final)
    require(predicted == [(x['offset'], x['destination']) for x in fields], 'compiler edges')
    require(predicted == edges and len(edges) == 41, 'ordered external references')
    require(len(native) == 339 and native == probe, 'instruction sequence')
    require(len(src) == len(code) and final == code, 'Rust placement')
    raw = shared.byte_progress.compare(src, code, fields)
    require(raw['relocation_qualified'] and raw['raw_equal_bytes'] == 1466 and
            raw['equal_non_relocation_bytes'] == raw['non_relocation_bytes'] == 1461,
            'unplaced comparison')
    a = target.frame(START)
    before, after = target.frame(0x51eaff0), target.frame(0x51eb7f0)
    cursor = before['lsda_va'] + ((len(before['lsda'])+3) & ~3)
    require(a['range'] == len(code) and a['cie_va'] == shared.CIE and
            shared.index_address(image, START) == a['fde'] == 0x132fd48 and
            a['lsda_va'] == cursor == 0x396118 and cursor+76 == after['lsda_va'], 'metadata extent')
    info = shared.frame(f, image, target, START, cursor)
    flips = dict(code=check_flip(final, code))
    for key in ['cie', 'fde', 'lsda']:
        data = bytes.fromhex(info[key+'_hex'])
        section = '.gcc_except_table' if key == 'lsda' else '.eh_frame'
        flips[key] = check_flip(data, image.read(info[key], len(data), section))
    choices = {}
    binaries = {'primary': src}
    for variant in ['ctl_threshold', 'ctl_endian', 'ctl_wrap', 'ctl_guard']:
        other = Archive(masked, None)
        _, body, control = other.bind(Corpus(directory/variant))
        alternate = placed(START, body, control)
        require(body != src and alternate != code, 'source control '+variant)
        choices[variant] = dict(size=len(body), raw_sha256=digest(body), fields=control)
        binaries[variant] = body
        if variant == 'ctl_guard':
            # The previous candidate is an equivalent guard at source level.
            # Keep the exact raw comparison over its shorter common prefix.
            opcodes, _ = instructions(other, START, alternate)
            match = SequenceMatcher(None, native, opcodes, autojunk=False)
            checked = shared.byte_progress.compare(body, code[:len(body)], control)
            choices[variant].update(prefix_comparison=checked, instructions=len(opcodes),
                                    aligned=sum(m.size for m in match.get_matching_blocks()))
            require(len(body) == 1623 and not checked['relocation_qualified'], 'guard control')
        if variant == 'ctl_threshold':
            diffs = [i for i in range(len(src)) if body[i] != src[i]]
            require(len(src) == len(body) and len(diffs) == 2 and
                    all((src[i], body[i]) == (0x88, 0x89) for i in diffs), 'two thresholds')
            choices[variant]['differences'] = diffs
    shifts = 0
    for field in fields:
        field['placed_i32'] = shared.i32(final, field['offset'])
        wrong = dict(field, symbol_va=field['symbol_va']+1)
        bad = placed(START, src, [wrong if x is field else x for x in fields])
        altered = instructions(tr, START, bad)[1]
        require(bad != code and altered != edges and shared.equivalent(bad, code, fields),
                'shifted binding')
        shifts += 1
    controls = dict(shifted_fields=shifts, flips=flips, variants=choices)
    owner = {hex(i.address): dict(bytes=i.bytes.hex(), op=i.mnemonic, operands=i.op_str)
             for i in tr.manual.disasm(tr.witness(CALLER), CALLER)
             if i.address-CALLER in [0x17, 0x38, 0x3c, 0x40, 0xc5, 0xca, 0xcf, 0xd2, 0xd7,
                                     0x105, 0x10b, 0x10f, 0x112, 0x145, 0x148]}
    require(all(owner[hex(pc)]['operands'] == operands for pc, operands in [
        (0x5828a47, 'rbx, qword ptr [rsi + 0x220]'), (0x5828a68, 'r14, [r15 + 0x20]'),
        (0x5828a6c, 'dword ptr [r15], 1'), (0x5828a70, '0x5828ac8'), (0x5828aff, 'rsi, r14'),
        (0x5828b02, hex(START)), (0x5828b07, 'rbp, rax'), (0x5828b35, 'dword ptr [rbp], 2'),
        (0x5828b3b, 'r12, qword ptr [rbp + 0x10]'), (0x5828b3f, 'rbx, r12'),
        (0x5828b42, '0x5828b62'), (0x5828b75, 'rdx, rbx'), (0x5828b78, '0x57c48f0')]) and
        owner['0x5828a70']['op'] == 'jne' and owner['0x5828b42']['op'] == 'jae',
        'archive writer height and tracker')
    dep = PACKETS/'RE-009-node115-db-table-delete'
    inputs = [PACKETS/'RE-009-i3910-tracker-placement/place.py',
              shared.ORIGINAL/'match.json', shared.ORIGINAL/'rebuilt.bin',
              Path('src/node115-base/src/build_mode.rs'), dep/'Cargo.toml', dep/'Cargo.lock',
              dep/'rocks-sys/Cargo.toml', *sorted((dep/'rocks-sys').rglob('*.rs'))]
    hashes = {str(p): digest(p.read_bytes()) for p in inputs}
    hashes.update({p: digest((HERE/p).read_bytes()) for p in ['table.rs', 'entry.rs', 'build.sh']})
    doc = dict(target_sha256=SHA, inputs=hashes, start=START, end=END,
               owner=owner, target_body_sha256=digest(code), object_size=len(src),
               object_symbol=f[1][0], object_sha256=digest(src), placed_sha256=digest(final),
               placed_equal=final == code, placed_equal_bytes=len(final), comparison=raw,
               target_edges=edges, fields=fields, instructions=len(native),
               metadata=info, controls=controls, objects=tr.objects, templates=tr.templates,
               dependencies=tr.origins, witnesses=tr.witnesses, plt=tr.plt)
    binaries['placed'] = final
    return doc, binaries


def main():
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    cli.add_argument('first', type=Path)
    cli.add_argument('second', type=Path, nargs='?')
    cli.add_argument('--write', action='store_true')
    args = cli.parse_args()
    image = shared.readers.Image()
    require(shared.readers.SHA == digest(image.data) == SHA, 'node #115')
    target = shared.unwind.load_target()
    doc, bins = compare(args.first, image, target, 0)
    if args.second:
        require(not args.first.samefile(args.second), 'distinct builds')
        other, second = compare(args.second, image, target, 0xa5)
        require(bins == second and shared.canonical(doc) == shared.canonical(other),
                'repeat comparison')
    report = HERE/'records.json'
    if args.write:
        require(args.second, 'recording requires two independent builds')
        for variant, blob in bins.items():
            (HERE/(variant+'.bin')).write_bytes(blob)
        report.write_text(json.dumps(doc, sort_keys=True, indent=2)+'\n')
    require(all((HERE/(key+'.bin')).read_bytes() == val for key, val in bins.items())
            and shared.canonical(json.loads(report.read_bytes())) == shared.canonical(doc),
            'packet replay')
    m, r, ctl = doc['metadata'], doc['comparison'], doc['controls']
    print('RE-009 #3910 node #115', SHA)
    print(f"archive entry {START:#x}..{END:#x} FDE {m['fde']:#x} LSDA {m['lsda']:#x}")
    print('complete body', r['bytes'], 'raw', r['raw_equal_bytes'], 'placed',
          doc['placed_equal_bytes'], 'instructions', doc['instructions'])
    print('outside compiler fields', r['equal_non_relocation_bytes'], '/', r['non_relocation_bytes'])
    print('all compiler fields agree in order', len(doc['fields']), 'rejected shifts', ctl['shifted_fields'])
    print('rejected byte flips', ctl['flips'])
    print('source controls', {k: v['size'] for k, v in ctl['variants'].items()})
    print('placed compiler body', digest(bins['placed']))
    print('retained Rust object', digest(bins['primary']))
    if args.second:
        print('identical unplaced bytes and predictions, fills 0x00 and 0xa5')


if __name__ == '__main__':
    main()
