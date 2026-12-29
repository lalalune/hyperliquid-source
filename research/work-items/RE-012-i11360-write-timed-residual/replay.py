"""Classify the in-tree write_timed residual against the matched standalone object.

Without arguments, validate the committed records against the retained bodies and
node #115. With four build directories, re-extract both post-LTO objects and their
repeat builds. No executable is run and no byte-window registration is performed.
"""
import argparse
import collections
import difflib
import hashlib
import importlib.util
import itertools
import json
from pathlib import Path
import re
import subprocess

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
MATCHED_PACKET = HERE.parent / 'RE-012-node115-tcp-write-polls'
_spec = importlib.util.spec_from_file_location('node115_tcp_write_polls', MATCHED_PACKET / 'replay.py')
wp = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(wp)

TARGET_SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
BASE_COMMIT = '9c32856014d146f746bbbfbf3deb8b4d1d71eb5a'
CANDIDATE_COMMIT = 'c82559b5cdf840727cb9a9b982dcf40e609a4778'
PR_CANDIDATE_OBJECT_SHA = '00181d3fef6104c36349962bbb0307cfdc3c754b1368f54d43a7bcdd133f61c5'
CANDIDATE_SHA = 'cdd594aa3a1e23690d24dffd71199c46a0bb4a01049e985d0b1b411c8acbc7a4'
MATCHED_SHA = 'c5c56f94428ba94c0ac31bf10775d43af3954f433984e7af3b70a86d3cb118b2'
START, SIZE = 0x2b7a290, 4755
NEEDLE = '11write_timed28'


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def instructions(text):
    result = []
    for line in text.splitlines():
        hit = re.match(r'^\s*([0-9a-f]+):\s+((?:[0-9a-f]{2}\s+)+)(.*?)\s*$', line)
        if hit:
            offset = int(hit[1], 16)
            code = bytes.fromhex(hit[2])
            assembly = hit[3]
            result.append(dict(offset=offset, size=len(code), code=code.hex(),
                               text=assembly, mnemonic=assembly.split()[0] if assembly else ''))
    return result


def cfg(rows, relocations, body_size):
    by_offset = {row['offset']: row for row in rows}
    relocation_offsets = {row[0] for row in relocations}
    leaders, targets = {0}, {}
    for index, row in enumerate(rows):
        mnemonic, offset = row['mnemonic'], row['offset']
        end = offset + row['size']
        has_relocation = any(offset <= field < end for field in relocation_offsets)
        hit = re.search(r'\b([0-9a-f]+)\s+<', row['text'])
        target = int(hit[1], 16) if hit and not has_relocation else None
        conditional = mnemonic.startswith('j') and mnemonic != 'jmp'
        if conditional or mnemonic == 'jmp':
            if target in by_offset:
                leaders.add(target)
                targets[offset] = target
            if conditional and index + 1 < len(rows):
                leaders.add(rows[index + 1]['offset'])
        elif mnemonic.startswith('ret') or mnemonic in ('ud2', 'hlt'):
            if index + 1 < len(rows):
                leaders.add(rows[index + 1]['offset'])
    ordered = sorted(leaders)
    blocks = []
    for index, start in enumerate(ordered):
        end = ordered[index + 1] if index + 1 < len(ordered) else body_size
        members = [row for row in rows if start <= row['offset'] < end]
        require(members, f'empty CFG leader {start:#x}')
        last = members[-1]
        successors = []
        if last['offset'] in targets:
            successors.append(targets[last['offset']])
        if last['mnemonic'].startswith('j') and last['mnemonic'] != 'jmp':
            successors.append(last['offset'] + last['size'])
        blocks.append(dict(start=start, end=end, size=end - start,
                           instructions=len(members), successors=successors,
                           terminal=last['mnemonic']))
    return blocks


def relocated_calls(rows, relocations, lsda_rows):
    result = []
    for field, kind, symbol, addend, _ in relocations:
        instruction = next((row for row in rows
                            if row['offset'] <= field < row['offset'] + row['size'] and
                            row['mnemonic'] == 'call'), None)
        if instruction is not None:
            result.append(dict(instruction_offset=instruction['offset'], field_offset=field,
                               kind=kind, symbol=symbol, addend=addend,
                               lsda_row=next((row for row in lsda_rows
                                              if row[0] == instruction['offset']), None)))
    return result


def load_function(path):
    path = Path(path)
    data = path.read_bytes()
    if not data.startswith(b'\x7fELF'):
        return None
    elf = wp.Elf(data)
    tables = [i for i, section in enumerate(elf.sections) if section[1] == 2]
    if not tables:
        return None
    symbols = elf.symbols(tables[0])
    hits = []
    for name, info, section, value, size in symbols:
        if info & 0xf == 2 and NEEDLE in name and size:
            hits.append((name, section, value, size))
    if not hits:
        return None
    require(len(hits) == 1, f'ambiguous write_timed symbols in {path}')
    name, section, value, size = hits[0]
    require(value == 0 and elf.names[section] == '.text.' + name, f'function section in {path}')
    body = elf.blob(section)[:size]
    relocations = []
    for index, candidate in enumerate(elf.sections):
        if candidate[1] == 4 and candidate[7] == section:
            for offset, info, addend in elf.rela(index):
                symbol = symbols[info >> 32]
                label = symbol[0] or elf.names[symbol[2]]
                relocations.append((offset, info & 0xffffffff, label, addend, symbol[1] & 0xf))
    relocations.sort()
    exception = elf.blob(elf.index('.gcc_except_table.' + name))
    rows = wp.lsda.decode_lsda(exception, 0, 0)['call_sites']
    rows = [[row['start_offset'], row['byte_length'], row['landing_pad'], row['action']]
            for row in rows]
    disassembly = subprocess.check_output(
        ['objdump', '-drw', '-Mintel', '--disassemble=' + name, str(path)], text=True)
    instruction_rows = instructions(disassembly)
    require(len(body) == SIZE, f'write_timed extent in {path}')
    return dict(object_sha256=sha(path.read_bytes()), symbol=name, body=body,
                relocations=relocations, lsda_rows=rows, instructions=instruction_rows,
                blocks=cfg(instruction_rows, relocations, len(body)),
                relocated_calls=relocated_calls(instruction_rows, relocations, rows))


def discover(directory):
    directory = Path(directory)
    paths = sorted(directory.glob('release/deps/*.o'))
    paths += sorted(directory.glob('x86_64-unknown-linux-gnu/release/deps/h-*.objs/*.o'))
    hits = [result for path in paths if (result := load_function(path)) is not None]
    require(len(hits) == 1, f'expected one write_timed object in {directory}, got {len(hits)}')
    return hits[0]


def serial_function(function):
    return dict(object_sha256=function['object_sha256'], symbol=function['symbol'],
                body_sha256=sha(function['body']), size=len(function['body']),
                relocations=[dict(offset=offset, kind=kind, symbol=symbol,
                                  addend=addend, symbol_type=symbol_type)
                             for offset, kind, symbol, addend, symbol_type in function['relocations']],
                lsda_rows=function['lsda_rows'],
                lsda_sha256=sha(json.dumps(function['lsda_rows'], separators=(',', ':')).encode()),
                instructions=function['instructions'],
                blocks=function['blocks'], relocated_calls=function['relocated_calls'])


def relocation_tuples(record):
    return [(row['offset'], row['kind'], row['symbol'], row['addend'], row['symbol_type'])
            for row in record['relocations']]


def mask(relocations):
    result = set()
    for offset, kind, _, _, _ in relocations:
        result.update(range(offset, offset + 4))
        if kind == 22:
            result.update(range(offset - 3, offset))
    return result


def pair_comparison(candidate, matched, candidate_relocations, matched_relocations):
    require(len(candidate) == len(matched) == SIZE, 'pair extents')
    combined = mask(candidate_relocations) | mask(matched_relocations)
    ordinary = [offset for offset in range(SIZE) if offset not in combined]
    different = [offset for offset in ordinary if candidate[offset] != matched[offset]]
    states = ['masked' if offset in combined else
              'equal' if candidate[offset] == matched[offset] else 'different'
              for offset in range(SIZE)]
    segments = []
    for kind, group in itertools.groupby(enumerate(states), lambda item: item[1]):
        positions = [position for position, _ in group]
        segments.append(dict(kind=kind, start=positions[0], end=positions[-1] + 1,
                             size=len(positions)))
    return dict(raw_equal_bytes=sum(a == b for a, b in zip(candidate, matched)),
                raw_equal_body=candidate == matched,
                union_masked_bytes=len(combined), compared_positions=len(ordinary),
                equal_compared_positions=len(ordinary) - len(different),
                different_compared_positions=len(different),
                relocation_masked_equal_body=not different, segments=segments)


def alignment(candidate_rows, matched_rows):
    matcher = difflib.SequenceMatcher(None, [row['mnemonic'] for row in candidate_rows],
                                      [row['mnemonic'] for row in matched_rows], autojunk=False)
    result = []
    for tag, c1, c2, m1, m2 in matcher.get_opcodes():
        def span(rows, first, last):
            if first < last:
                return [rows[first]['offset'], rows[last - 1]['offset'] + rows[last - 1]['size']]
            offset = rows[first]['offset'] if first < len(rows) else SIZE
            return [offset, offset]
        result.append(dict(tag=tag, candidate_instruction_range=[c1, c2],
                           matched_instruction_range=[m1, m2],
                           candidate_byte_range=span(candidate_rows, c1, c2),
                           matched_byte_range=span(matched_rows, m1, m2)))
    return result


def summarize(candidate, matched, comparison, aligned):
    cblocks, mblocks = candidate['blocks'], matched['blocks']
    cextents = {(block['start'], block['end']) for block in cblocks}
    mextents = {(block['start'], block['end']) for block in mblocks}
    crows = {tuple(row) for row in candidate['lsda_rows']}
    mrows = {tuple(row) for row in matched['lsda_rows']}
    ccount = collections.Counter(map(tuple, candidate['lsda_rows']))
    mcount = collections.Counter(map(tuple, matched['lsda_rows']))
    return dict(
        candidate_instructions=len(candidate['instructions']),
        matched_instructions=len(matched['instructions']),
        candidate_basic_blocks=len(cblocks), matched_basic_blocks=len(mblocks),
        candidate_cfg_edges=sum(len(block['successors']) for block in cblocks),
        matched_cfg_edges=sum(len(block['successors']) for block in mblocks),
        candidate_call_instructions=sum(row['mnemonic'] == 'call' for row in candidate['instructions']),
        matched_call_instructions=sum(row['mnemonic'] == 'call' for row in matched['instructions']),
        candidate_relocation_fields=len(candidate['relocations']),
        matched_relocation_fields=len(matched['relocations']),
        candidate_lsda_rows=len(candidate['lsda_rows']), matched_lsda_rows=len(matched['lsda_rows']),
        same_offset_block_extents=len(cextents & mextents),
        lsda_set_intersection=len(crows & mrows),
        lsda_multiset_intersection=sum((ccount & mcount).values()),
        mnemonic_alignment_equal_instructions=sum(
            row['candidate_instruction_range'][1] - row['candidate_instruction_range'][0]
            for row in aligned if row['tag'] == 'equal'),
        mnemonic_alignment_runs=len(aligned),
        mnemonic_alignment_non_equal_runs=sum(row['tag'] != 'equal' for row in aligned),
        mnemonic_alignment_run_tags=dict(collections.Counter(row['tag'] for row in aligned)),
        candidate_relocation_kinds=dict(collections.Counter(
            str(row['kind']) for row in candidate['relocations'])),
        matched_relocation_kinds=dict(collections.Counter(
            str(row['kind']) for row in matched['relocations'])),
        raw_equal_bytes=comparison['raw_equal_bytes'],
        union_masked_bytes=comparison['union_masked_bytes'],
        compared_positions=comparison['compared_positions'],
        equal_compared_positions=comparison['equal_compared_positions'],
        different_compared_positions=comparison['different_compared_positions'],
        body_segments=len(comparison['segments']),
        different_body_segments=sum(row['kind'] == 'different' for row in comparison['segments']))


def derive_summary(candidate, matched, comparison, aligned):
    # Keep the hot loop straightforward; summarize's public shape is defined here.
    result = summarize(candidate, matched, comparison, [])
    result.update(
        mnemonic_alignment_equal_instructions=sum(
            row['candidate_instruction_range'][1] - row['candidate_instruction_range'][0]
            for row in aligned if row['tag'] == 'equal'),
        mnemonic_alignment_runs=len(aligned),
        mnemonic_alignment_non_equal_runs=sum(row['tag'] != 'equal' for row in aligned),
        mnemonic_alignment_run_tags=dict(collections.Counter(row['tag'] for row in aligned)),
        candidate_relocated_unwind_calls=sum(row['lsda_row'] is not None
                                             for row in candidate['relocated_calls']),
        matched_relocated_unwind_calls=sum(row['lsda_row'] is not None
                                           for row in matched['relocated_calls']))
    return result


def extract(directories):
    candidate = discover(directories[0])
    candidate_repeat = discover(directories[1])
    matched = discover(directories[2])
    matched_repeat = discover(directories[3])
    for label, first, second in [('candidate', candidate, candidate_repeat),
                                 ('matched', matched, matched_repeat)]:
        keys = ('body', 'relocations', 'lsda_rows', 'instructions', 'blocks', 'relocated_calls')
        require(all(first[key] == second[key] for key in keys), f'{label} repeat build differs')
    crecord, mrecord = serial_function(candidate), serial_function(matched)
    comparison = pair_comparison(candidate['body'], matched['body'],
                                 candidate['relocations'], matched['relocations'])
    aligned = alignment(candidate['instructions'], matched['instructions'])
    return dict(schema=1, target=dict(sha256=TARGET_SHA, start=hex(START), size=SIZE,
                                      body_sha256=wp.FUNCS[1]['body']),
                base_commit=BASE_COMMIT,
                inputs=dict(candidate=dict(pr=11509, source_commit=CANDIDATE_COMMIT,
                                           pr_object_sha256=PR_CANDIDATE_OBJECT_SHA,
                                           body_file='candidate.hex', object_sha256=candidate['object_sha256'],
                                           repeat_object_sha256=candidate_repeat['object_sha256']),
                            matched=dict(packet='RE-012-node115-tcp-write-polls',
                                         body_file='matched.hex', object_sha256=matched['object_sha256'],
                                         repeat_object_sha256=matched_repeat['object_sha256'])),
                candidate=crecord, matched=mrecord,
                comparison=comparison, mnemonic_alignment=aligned,
                summary=derive_summary(crecord, mrecord, comparison, aligned)), candidate['body'], matched['body']


def validate_function(record, body, label):
    require(record['body_sha256'] == sha(body), f'{label} retained body digest')
    require(record['size'] == len(body) == SIZE, f'{label} extent')
    require(record['lsda_sha256'] == sha(json.dumps(record['lsda_rows'], separators=(',', ':')).encode()),
            f'{label} complete LSDA rows')
    rows = record['instructions']
    require(rows and rows[0]['offset'] == 0 and rows[-1]['offset'] + rows[-1]['size'] == SIZE,
            f'{label} instruction coverage bounds')
    for index, row in enumerate(rows):
        require(row['size'] == len(bytes.fromhex(row['code'])), f'{label} instruction bytes {index}')
        require(body[row['offset']:row['offset'] + row['size']].hex() == row['code'],
                f'{label} instruction body binding {index}')
        if index:
            require(rows[index - 1]['offset'] + rows[index - 1]['size'] == row['offset'],
                    f'{label} instruction coverage gap {index}')
    relocations = relocation_tuples(record)
    require(record['blocks'] == cfg(rows, relocations, SIZE), f'{label} CFG records')
    require(record['relocated_calls'] == relocated_calls(rows, relocations, record['lsda_rows']),
            f'{label} direct-call records')
    return relocations


def validate(report, candidate_body, matched_body, image=None):
    require(report['schema'] == 1, 'record schema')
    require(report['target'] == dict(sha256=TARGET_SHA, start=hex(START), size=SIZE,
                                     body_sha256=wp.FUNCS[1]['body']), 'target identity')
    require(report['base_commit'] == BASE_COMMIT and
            report['inputs']['candidate']['source_commit'] == CANDIDATE_COMMIT, 'input provenance')
    require(report['candidate']['body_sha256'] == CANDIDATE_SHA and
            report['matched']['body_sha256'] == MATCHED_SHA, 'input body identities')
    cr = validate_function(report['candidate'], candidate_body, 'candidate')
    mr = validate_function(report['matched'], matched_body, 'matched')
    comparison = pair_comparison(candidate_body, matched_body, cr, mr)
    require(comparison == report['comparison'], 'pair comparison or mismatch segmentation')
    require(not comparison['raw_equal_body'] and not comparison['relocation_masked_equal_body'],
            'unsupported candidate/matched identity')
    aligned = alignment(report['candidate']['instructions'], report['matched']['instructions'])
    require(aligned == report['mnemonic_alignment'], 'mnemonic alignment records')
    require(sum(row['candidate_instruction_range'][1] - row['candidate_instruction_range'][0]
                for row in aligned) == len(report['candidate']['instructions']),
            'candidate alignment coverage')
    require(sum(row['matched_instruction_range'][1] - row['matched_instruction_range'][0]
                for row in aligned) == len(report['matched']['instructions']),
            'matched alignment coverage')
    require(derive_summary(report['candidate'], report['matched'], comparison, aligned) == report['summary'],
            'summary metrics')
    if image is None:
        image = wp.target_image()
    target, native_rows = wp.target_body(image, wp.FUNCS[1])
    rebuilt = dict(body=matched_body, relocs=mr, rows=report['matched']['lsda_rows'])
    placed, _, stats = wp.place(wp.FUNCS[1], image, target, rebuilt)
    require(placed == target and rebuilt['rows'] == native_rows, 'matched relocation-qualified identity')
    require(stats == dict(raw_equal=4277, fields=118, relaxed_tls=2, referents=67, masked_bytes=478),
            'matched placement stats')
    candidate_masked = mask(cr)
    require(any(candidate_body[offset] != target[offset]
                for offset in range(SIZE) if offset not in candidate_masked),
            'unsupported candidate/native relocation-field-masked identity')
    return stats


def retained():
    report = json.loads((HERE / 'records.json').read_text(encoding="utf-8"))
    candidate = bytes.fromhex((HERE / 'candidate.hex').read_text(encoding="utf-8"))
    matched = bytes.fromhex((HERE / 'matched.hex').read_text(encoding="utf-8"))
    return report, candidate, matched


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--candidate-build', type=Path)
    parser.add_argument('--candidate-repeat-build', type=Path)
    parser.add_argument('--matched-build', type=Path)
    parser.add_argument('--matched-repeat-build', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    directories = [args.candidate_build, args.candidate_repeat_build,
                   args.matched_build, args.matched_repeat_build]
    if any(directories):
        require(all(directories), 'all four build directories are required')
        report, candidate, matched = extract(directories)
        if args.write:
            (HERE / 'records.json').write_text(json.dumps(report, indent=1) + '\n', encoding="utf-8")
            (HERE / 'candidate.hex').write_text(candidate.hex() + '\n', encoding="utf-8")
            (HERE / 'matched.hex').write_text(matched.hex() + '\n', encoding="utf-8")
        else:
            old_report, old_candidate, old_matched = retained()
            require(report == old_report and candidate == old_candidate and matched == old_matched,
                    'fresh object evidence differs from committed records')
    else:
        require(not args.write, '--write requires fresh build directories')
        report, candidate, matched = retained()
    stats = validate(report, candidate, matched)
    print('target', TARGET_SHA)
    print('candidate/matched', CANDIDATE_SHA, MATCHED_SHA)
    print('instructions', report['summary']['candidate_instructions'], report['summary']['matched_instructions'],
          'blocks', report['summary']['candidate_basic_blocks'], report['summary']['matched_basic_blocks'],
          'LSDA', report['summary']['candidate_lsda_rows'], report['summary']['matched_lsda_rows'])
    print('union-masked residual', report['summary']['different_compared_positions'], '/',
          report['summary']['compared_positions'], 'different; no registration')
    print('matched placement revalidated', stats)


if __name__ == '__main__':
    main()
