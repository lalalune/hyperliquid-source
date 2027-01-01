"""Replay the periodic outer-poll FDE/LSDA negative result against node #115."""
from pathlib import Path
import copy
import hashlib
import importlib.util
import json
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from bole_rate115 import Image, SHA256  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import eh_frame_records  # noqa: E402


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


LSDA = load('outer_lsda', ROOT / 'research/work-items/RE-002-node115-elf-relro-lsda/census.py')
UNWIND = load('outer_unwind', ROOT / 'research/work-items/RE-002-node115-elf-poll-unwind/replay.py')
require = LSDA.require
TARGET = 0x15d5b00
CANDIDATE = 0x3cd60
VARIANTS = ('helper', 'block', 'match', 'await_binding')


def digest(data):
    return hashlib.sha256(data).hexdigest()


def plain(value):
    return json.loads(json.dumps(value, sort_keys=True))


def size(record):
    return record.get('size', record.get('source_size'))


def instructions(record):
    body = bytes.fromhex(record['body_hex'])
    sites = record['lsda']['sites']
    code = UNWIND.disassemble(body, record['address'])
    edges = UNWIND.sites_for(code, len(body), sites)
    calls = [dict(offset=pc, mnemonic=insn.mnemonic, operands=insn.op_str, edge=edges.get(pc))
             for pc, insn in code.items()
             if insn.mnemonic == 'call' or pc in {s[2] for s in sites if s[2]}]
    stack = [dict(offset=pc, mnemonic=insn.mnemonic, operands=insn.op_str)
             for pc, insn in code.items() if 'rsp' in insn.op_str]
    require(plain(calls) == record['calls'], 'call/landing-pad disassembly drift')
    require(plain(stack) == record['stack_accesses'], 'stack disassembly drift')


def verify_record(record):
    body = bytes.fromhex(record['body_hex'])
    require(len(body) == size(record), 'body extent')
    require(record['fde']['start'] == record['address'] and
            record['fde']['end'] - record['fde']['start'] == len(body), 'FDE extent')
    if 'linked_body_sha256' in record:
        require(digest(body) == record['linked_body_sha256'], 'linked body digest')
    if 'relocations' in record:
        unrelocated = bytearray(body)
        for row in record['relocations']:
            offset = row['offset']
            require(row['width'] == 4 and 0 <= offset <= len(body) - 4, 'relocation extent')
            unrelocated[offset:offset + 4] = bytes(4)
        require(digest(unrelocated) == record['source_body_sha256'], 'object body digest')
    raw = bytes.fromhex(record['lsda']['raw_hex'])
    after, sites, type_slots, padding = LSDA.decode(raw, 0, len(raw))
    require(after == len(raw), 'LSDA record extent')
    require(plain(sites) == record['lsda']['sites'], 'LSDA call-site drift')
    require(plain(type_slots) == record['lsda']['type_slots'] and
            padding == record['lsda']['padding'], 'LSDA action/padding drift')
    instructions(record)


def outer_prefix(source, target, relocations):
    masked = {p + i for row in relocations for p in [row['offset']] for i in range(4)
              if p + i < len(target)}
    differences = [i for i, (a, b) in enumerate(zip(source, target)) if a != b]
    return dict(source_size=len(source), target_size=len(target),
                raw_prefix_equal_bytes=len(target) - len(differences),
                masked_prefix_relocation_bytes=len(masked),
                non_relocation_prefix_differences=len(set(differences) - masked),
                raw_prefix_difference_offsets=differences,
                relocation_qualified=False)


def replay(evidence=None, verify_sources=True):
    expected = json.loads((HERE / 'evidence.json').read_bytes())
    evidence = expected if evidence is None else evidence
    require(evidence['target_sha256'] == SHA256 and not evidence['registered'], 'scope/identity')
    data = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    require(digest(data) == SHA256, 'target digest')
    sec = sections(data)
    fde = next(f for f in eh_frame_records(data, sec)[1] if f['start'] == TARGET)
    target = evidence['target']
    require(fde == target['fde'], 'target FDE record')
    image = Image(data)
    body = bytes(image.blob[image.offset(TARGET):image.offset(fde['end'])])
    require(body == bytes.fromhex(target['body_hex']), 'target body drift')
    area = next(s for s in sec if s['name'] == '.gcc_except_table')
    after, sites, type_slots, padding = LSDA.decode(
        data, fde['lsda'], area['offset'] + area['size'])
    require(data[fde['lsda']:after] == bytes.fromhex(target['lsda']['raw_hex']), 'target raw LSDA')
    require(plain(sites) == target['lsda']['sites'] and plain(type_slots) == target['lsda']['type_slots']
            and padding == target['lsda']['padding'], 'target decoded LSDA')
    verify_record(target)

    candidate = evidence['candidate']
    require((size(candidate), size(target)) == (469, 430), 'negative-control extents')
    require((len(candidate['lsda']['sites']), len(target['lsda']['sites'])) == (14, 10),
            'cleanup entry counts')
    require(candidate['comparison'] == outer_prefix(
        bytes.fromhex(candidate['body_hex']), body, candidate['relocations']), 'candidate comparison')
    verify_record(candidate)
    shared = [c for c in target['calls'] if c['offset'] in (0x51, 0x81, 0x93, 0xa7)]
    require(len(shared) == 4 and all(c['edge'] == [0x19c, 0, []] for c in shared),
            'target shared spawn cleanup')
    require(sum(c['mnemonic'] == 'call' and c['operands'] == '0x63f0a50'
                for c in target['calls']) == 1, 'target resume count')
    require(sum(c['mnemonic'] == 'call' and c['operands'] == '0xbd780'
                for c in candidate['calls']) == 2, 'candidate resume count')

    for variant in VARIANTS:
        record = evidence['probes'][variant]
        verify_record(record)
        require(record['comparison'] == outer_prefix(
            bytes.fromhex(record['body_hex']), body, record['relocations']), f'{variant} comparison')
        require(sum(c['mnemonic'] == 'call' and c['operands'] == '0xbd780'
                    for c in record['calls']) == 2, f'{variant} resume count')
        if verify_sources:
            source = (HERE / 'probes' / variant / 'production.rs').read_bytes()
            require(digest(source) == record['production_sha256'], f'{variant} source digest')
        if variant == 'helper':
            require(size(record) == 472 and len(record['lsda']['sites']) == 14 and
                    record['comparison']['non_relocation_prefix_differences'] == 311,
                    'helper negative result')
        else:
            for key in ('body_hex', 'source_body_sha256', 'calls', 'stack_accesses'):
                require(record[key] == candidate[key], f'{variant} baseline identity: {key}')
            require(record['lsda']['raw_hex'] == candidate['lsda']['raw_hex'],
                    f'{variant} baseline LSDA identity')
    return dict(target_sha256=SHA256, registered=False, target_size=430, candidate_size=469,
                target_sites=10, candidate_sites=14, helper_size=472,
                baseline_identical_probes=['block', 'match', 'await_binding'])


def main():
    print(json.dumps(replay(), indent=2, sort_keys=True))


if __name__ == '__main__':
    main()
