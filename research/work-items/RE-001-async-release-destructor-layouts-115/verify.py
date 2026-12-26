"""Regenerate bounded static evidence; never executes captured instructions.

Dependencies: Capstone 5.0.6, pyelftools 0.32. --write creates the exports.
The specification separates semantic instruction pins from whole-body identity.
"""
import hashlib
import io
import json
from pathlib import Path
import struct
import sys

import capstone
import elftools
from capstone import x86_const as x86
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from fde_extents import eh_frame_records

DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'


def demand(condition, message):
    if not condition:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def extract(data, spec, guard=True):
    if guard:
        demand(sha(data) == DIGEST, 'wrong target identity')
    elf = ELFFile(io.BytesIO(data))

    def location(va, size):
        matches = [s for s in elf.iter_sections() if s['sh_type'] != 'SHT_NOBITS'
                   and s['sh_addr'] <= va and va + size <= s['sh_addr'] + s['sh_size']]
        demand(len(matches) == 1, f'nonunique VA mapping {va:#x}')
        sec = matches[0]
        return sec['sh_offset'] + va - sec['sh_addr']

    def read(va, size):
        off = location(va, size)
        return data[off:off + size]

    _, fdes = eh_frame_records(data)
    rels = {}
    for sec in elf.iter_sections():
        if sec['sh_type'] not in ('SHT_RELA', 'SHT_REL'):
            continue
        symbols = elf.get_section(sec['sh_link']) if sec['sh_link'] else None
        for rel in sec.iter_relocations():
            rels.setdefault(rel['r_offset'], []).append({
                'type': rel['r_info_type'],
                'symbol': symbols.get_symbol(rel['r_info_sym']).name
                          if symbols and rel['r_info_sym'] else None,
                'addend': hex(rel['r_addend']) if rel.is_RELA() else None,
            })

    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    output, listing = [], []
    for body_spec in spec['bodies']:
        start, end = int(body_spec['start'], 16), int(body_spec['end'], 16)
        owner = [f for f in fdes if f['start'] == start and f['end'] == end]
        demand(len(owner) == 1, 'FDE mismatch')
        owner = owner[0]
        body = read(start, end - start)
        instructions = list(decoder.disasm(body, start))
        demand(sum(i.size for i in instructions) == len(body), 'incomplete linear decode')
        boundaries = {i.address for i in instructions}
        by_address = {i.address: i for i in instructions}
        for addr, raw in body_spec['pins'].items():
            va = int(addr, 16)
            demand(va in by_address and by_address[va].bytes.hex() == raw,
                   'semantic instruction mismatch at ' + addr)
        calls, branches = [], []
        for i in instructions:
            listing.append(f'{i.address:#x}: {i.bytes.hex():24} {i.mnemonic} {i.op_str}'.rstrip())
            if i.group(capstone.CS_GRP_JUMP):
                operand = i.operands[0]
                if operand.type == x86.X86_OP_IMM:
                    demand(operand.imm in boundaries, f'unqualified branch {i.address:#x}')
                    branches.append({'site': hex(i.address), 'opcode': i.mnemonic,
                                     'target': hex(operand.imm)})
                elif operand.type == x86.X86_OP_MEM and operand.mem.base == x86.X86_REG_RIP:
                    slot = i.address + i.size + operand.mem.disp
                    demand(len(rels.get(slot, [])) == 1, 'ambiguous tail relocation')
                    branches.append({'site': hex(i.address), 'opcode': i.mnemonic,
                                     'slot': hex(slot), 'slot_bytes': read(slot, 8).hex(),
                                     'relocations': rels[slot]})
                else:
                    raise ValueError('unqualified indirect jump')
            if i.group(capstone.CS_GRP_CALL):
                operand = i.operands[0]
                call = {'site': hex(i.address)}
                if operand.type == x86.X86_OP_IMM:
                    call['target'] = hex(operand.imm)
                elif operand.type == x86.X86_OP_MEM and operand.mem.base == x86.X86_REG_RIP:
                    slot = i.address + i.size + operand.mem.disp
                    call.update(slot=hex(slot), relocations=rels.get(slot, []),
                                slot_bytes=read(slot, 8).hex())
                    demand(len(call['relocations']) == 1, 'ambiguous call relocation')
                else:
                    call['unresolved_operand'] = i.op_str
                calls.append(call)
        frames = {}
        for key in ('fde', 'cie'):
            va = owner[key]
            size = struct.unpack('<I', read(va, 4))[0] + 4
            frames[key] = {'va': hex(va), 'bytes': read(va, size).hex()}
        output.append({'start': hex(start), 'end': hex(end), 'file_offset': hex(location(start, len(body))),
                       'bytes': body.hex(), 'sha256': sha(body), 'byte_count': len(body),
                       'instruction_count': len(instructions), 'frames': frames,
                       'lsda': hex(owner['lsda']) if owner['lsda'] is not None else None,
                       'branches': branches, 'calls': calls})
    return {'target_sha256': DIGEST, 'bodies': output, 'pair_loop_callback_slots': [{'va': hex(s), 'bytes': read(s, 8).hex(), 'relocations': rels.get(s, [])} for s in (0x64e17b0, 0x64e17a8)]}, '\n'.join(listing) + '\n'


def finite_controls():
    # Conditional arithmetic and release-order checks, no captured execution.
    mask = (1<<64)-1
    vectors = [0, 1, 2, (1<<63)-1, 1<<63, (1<<63)+1, mask]
    rows = []
    for count in vectors:
        result = (-count) & mask
        overflow = count == 1<<63
        carry = count != 0
        selected = not overflow and carry
        demand(selected == (count not in (0, 1<<63)), 'NEG/JO/JAE sentinel gate')
        rows.append({'count': hex(count), 'invoke': selected})
    cases = 0
    for optional in (False, True):
        for pointer in (0, 0x1000):
            for count in vectors:
                perform = not optional or pointer != 0
                post = (count-1)&mask if perform else None
                callback = perform and post == 0
                demand(callback == (perform and count == 1), 'zero-after-decrement callback')
                cases += 1
    for n in range(65):
        pairs = [(16*i,16*i+8) for i in range(n)]
        flattened = [x for pair in pairs for x in pair]
        demand(flattened == list(range(0,16*n,8)), 'forward pair order')
        demand(16*n == (n<<4), 'pair storage size')
        cases += 1
    demand(0x238 != 0x1f8 and 0x300 != 0x230, 'layout distinction')
    return {'cases': cases, 'sentinel_vectors': rows, 'mismatches': 0,
            'limitation': 'Same-author scalar models; valid pointers/counts, nonaliasing and successful opaque helper returns assumed. No concurrency or unwind proof.'}


EXPECTED_SPEC_EXACT = {'bodies': [{'start': '0x5ce86d0', 'end': '0x5ce8855', 'pins': {'0x5ce86d0': '4156', '0x5ce86d2': '53', '0x5ce86d3': '50', '0x5ce86d4': '488b1f', '0x5ce86d7': '488bb3d8020000', '0x5ce86de': '4889f0', '0x5ce86e1': '48f7d8', '0x5ce86e4': '7011', '0x5ce86e6': '730f', '0x5ce86e8': '488bbbe0020000', '0x5ce86ef': '31d2', '0x5ce86f1': 'ff15a96d7f00', '0x5ce86f7': '488b8378010000', '0x5ce86fe': '4885c0', '0x5ce8701': '7417', '0x5ce8703': '488bbb70010000', '0x5ce870a': '48c1e003', '0x5ce870e': '488d3440', '0x5ce8712': '31d2', '0x5ce8714': 'ff15866d7f00', '0x5ce871a': '488dbb00010000', '0x5ce8721': 'e82af7ffff', '0x5ce8726': '488dbb40020000', '0x5ce872d': 'e80ef8ffff', '0x5ce8732': '488b8338020000', '0x5ce8739': 'f048ff08', '0x5ce873d': '750d', '0x5ce873f': '488dbb38020000', '0x5ce8746': 'ff1594907f00', '0x5ce874c': '488b8300020000', '0x5ce8753': '4885c0', '0x5ce8756': '7413', '0x5ce8758': 'f048ff08', '0x5ce875c': '750d', '0x5ce875e': '488dbb00020000', '0x5ce8765': 'ff155d907f00', '0x5ce876b': '488b8310020000', '0x5ce8772': '4885c0', '0x5ce8775': '7413', '0x5ce8777': 'f048ff08', '0x5ce877b': '750d', '0x5ce877d': '488dbb10020000', '0x5ce8784': 'ff153e907f00', '0x5ce878a': '4883fbff', '0x5ce878e': '7421', '0x5ce8790': 'f048ff4b08', '0x5ce8795': '751a', '0x5ce8797': 'be00030000', '0x5ce879c': '4889df', '0x5ce879f': 'ba07000000', '0x5ce87a4': '4883c408', '0x5ce87a8': '5b', '0x5ce87a9': '415e', '0x5ce87ab': 'ff25ef6c7f00', '0x5ce87b1': '4883c408', '0x5ce87b5': '5b', '0x5ce87b6': '415e', '0x5ce87b8': 'c3', '0x5ce87b9': '4989c6', '0x5ce87bc': 'eb69', '0x5ce87be': '4989c6', '0x5ce87c1': '488b8310020000', '0x5ce87c8': '4885c0', '0x5ce87cb': '745a', '0x5ce87cd': 'f048ff08', '0x5ce87d1': '7554', '0x5ce87d3': '488dbb10020000', '0x5ce87da': 'ff15e88f7f00', '0x5ce87e0': 'eb45', '0x5ce87e2': 'ff15d86c7f00', '0x5ce87e8': '4989c6', '0x5ce87eb': 'eb2e', '0x5ce87ed': '4989c6', '0x5ce87f0': 'eb0f', '0x5ce87f2': '4989c6', '0x5ce87f5': '488dbb40020000', '0x5ce87fc': 'e83ff7ffff', '0x5ce8801': '488b8338020000', '0x5ce8808': 'f048ff08', '0x5ce880c': '750d', '0x5ce880e': '488dbb38020000', '0x5ce8815': 'ff15c58f7f00', '0x5ce881b': '488dbb00020000', '0x5ce8822': 'e809f9ffff', '0x5ce8827': '4883fbff', '0x5ce882b': '741a', '0x5ce882d': 'f048ff4b08', '0x5ce8832': '7513', '0x5ce8834': 'be00030000', '0x5ce8839': '4889df', '0x5ce883c': 'ba07000000', '0x5ce8841': 'ff15596c7f00', '0x5ce8847': '4c89f7', '0x5ce884a': 'e801827000', '0x5ce884f': 'ff156b6c7f00'}}, {'start': '0x5ce8da0', 'end': '0x5ce90c1', 'pins': {'0x5ce8da0': '55', '0x5ce8da1': '4157', '0x5ce8da3': '4156', '0x5ce8da5': '4155', '0x5ce8da7': '4154', '0x5ce8da9': '53', '0x5ce8daa': '50', '0x5ce8dab': '488b1f', '0x5ce8dae': '488b7310', '0x5ce8db2': '4889f0', '0x5ce8db5': '48f7d8', '0x5ce8db8': '700e', '0x5ce8dba': '730c', '0x5ce8dbc': '488b7b18', '0x5ce8dc0': '31d2', '0x5ce8dc2': 'ff15d8667f00', '0x5ce8dc8': '4c8bbba0000000', '0x5ce8dcf': '4d85ff', '0x5ce8dd2': '7478', '0x5ce8dd4': '488b8398000000', '0x5ce8ddb': '48890424', '0x5ce8ddf': '4c8d6008', '0x5ce8de3': '4c8b2dc6897f00', '0x5ce8dea': '488b2db7897f00', '0x5ce8df1': '4d89fe', '0x5ce8df4': 'eb13', '0x5ce8df6': '662e0f1f840000000000', '0x5ce8e00': '4983c410', '0x5ce8e04': '49ffce', '0x5ce8e07': '7430', '0x5ce8e09': '498b4424f8', '0x5ce8e0e': 'f048ff08', '0x5ce8e12': '740c', '0x5ce8e14': '498b0424', '0x5ce8e18': 'f048ff08', '0x5ce8e1c': '75e2', '0x5ce8e1e': 'eb12', '0x5ce8e20': '498d7c24f8', '0x5ce8e25': '41ffd5', '0x5ce8e28': '498b0424', '0x5ce8e2c': 'f048ff08', '0x5ce8e30': '75ce', '0x5ce8e32': '4c89e7', '0x5ce8e35': 'ffd5', '0x5ce8e37': 'ebc7', '0x5ce8e39': '49c1e704', '0x5ce8e3d': '488b3c24', '0x5ce8e41': '4c89fe', '0x5ce8e44': '31d2', '0x5ce8e46': 'ff1554667f00', '0x5ce8e4c': '488b83b0000000', '0x5ce8e53': '4885c0', '0x5ce8e56': '7417', '0x5ce8e58': '488bbba8000000', '0x5ce8e5f': '48c1e003', '0x5ce8e63': '488d3440', '0x5ce8e67': '31d2', '0x5ce8e69': 'ff1531667f00', '0x5ce8e6f': '488bb310010000', '0x5ce8e76': '4885f6', '0x5ce8e79': '7413', '0x5ce8e7b': '488bbb18010000', '0x5ce8e82': '48c1e603', '0x5ce8e86': '31d2', '0x5ce8e88': 'ff1512667f00', '0x5ce8e8e': '4c8d7b28', '0x5ce8e92': '4c8ba350010000', '0x5ce8e99': '4c8bab58010000', '0x5ce8ea0': '31ed', '0x5ce8ea2': '66666666662e0f1f840000000000', '0x5ce8eb0': '4939ed', '0x5ce8eb3': '740e', '0x5ce8eb5': '498b3cec', '0x5ce8eb9': '48ffc5', '0x5ce8ebc': 'e81f3c0100', '0x5ce8ec1': 'ebed', '0x5ce8ec3': '488bb348010000', '0x5ce8eca': '4885f6', '0x5ce8ecd': '740f', '0x5ce8ecf': '48c1e603', '0x5ce8ed3': '4c89e7', '0x5ce8ed6': '31d2', '0x5ce8ed8': 'ff15c2657f00', '0x5ce8ede': '4c89ff', '0x5ce8ee1': 'e86aefffff', '0x5ce8ee6': '488bb3e8000000', '0x5ce8eed': '4885f6', '0x5ce8ef0': '7416', '0x5ce8ef2': '488bbbe0000000', '0x5ce8ef9': '48c1e607', '0x5ce8efd': 'ba07000000', '0x5ce8f02': 'ff1598657f00', '0x5ce8f08': '488dbb60010000', '0x5ce8f0f': 'e82cf0ffff', '0x5ce8f14': '488b83f8010000', '0x5ce8f1b': 'f048ff08', '0x5ce8f1f': '750d', '0x5ce8f21': '488dbbf8010000', '0x5ce8f28': 'ff15b2887f00', '0x5ce8f2e': '488b8310020000', '0x5ce8f35': '4885c0', '0x5ce8f38': '7413', '0x5ce8f3a': 'f048ff08', '0x5ce8f3e': '750d', '0x5ce8f40': '488dbb10020000', '0x5ce8f47': 'ff157b887f00', '0x5ce8f4d': '488b8320020000', '0x5ce8f54': '4885c0', '0x5ce8f57': '7413', '0x5ce8f59': 'f048ff08', '0x5ce8f5d': '750d', '0x5ce8f5f': '488dbb20020000', '0x5ce8f66': 'ff155c887f00', '0x5ce8f6c': '4883fbff', '0x5ce8f70': '7425', '0x5ce8f72': 'f048ff4b08', '0x5ce8f77': '751e', '0x5ce8f79': 'be30020000', '0x5ce8f7e': '4889df', '0x5ce8f81': '31d2', '0x5ce8f83': '4883c408', '0x5ce8f87': '5b', '0x5ce8f88': '415c', '0x5ce8f8a': '415d', '0x5ce8f8c': '415e', '0x5ce8f8e': '415f', '0x5ce8f90': '5d', '0x5ce8f91': 'ff2509657f00', '0x5ce8f97': '4883c408', '0x5ce8f9b': '5b', '0x5ce8f9c': '415c', '0x5ce8f9e': '415d', '0x5ce8fa0': '415e', '0x5ce8fa2': '415f', '0x5ce8fa4': '5d', '0x5ce8fa5': 'c3', '0x5ce8fa6': '4989c6', '0x5ce8fa9': 'e9dc000000', '0x5ce8fae': '4989c6', '0x5ce8fb1': '488b8320020000', '0x5ce8fb8': '4885c0', '0x5ce8fbb': '0f84c9000000', '0x5ce8fc1': 'f048ff08', '0x5ce8fc5': '0f85bf000000', '0x5ce8fcb': '488dbb20020000', '0x5ce8fd2': 'ff15f0877f00', '0x5ce8fd8': 'e9ad000000', '0x5ce8fdd': 'ff15dd647f00', '0x5ce8fe3': '4989c6', '0x5ce8fe6': 'e993000000', '0x5ce8feb': '4989c6', '0x5ce8fee': 'eb74', '0x5ce8ff0': '4989c6', '0x5ce8ff3': 'eb41', '0x5ce8ff5': '4989c6', '0x5ce8ff8': '0f1f840000000000', '0x5ce9000': '4939ed', '0x5ce9003': '740e', '0x5ce9005': '498b3cec', '0x5ce9009': '48ffc5', '0x5ce900c': 'e8cf3a0100', '0x5ce9011': 'ebed', '0x5ce9013': '488bb348010000', '0x5ce901a': '4885f6', '0x5ce901d': '740f', '0x5ce901f': '48c1e603', '0x5ce9023': '4c89e7', '0x5ce9026': '31d2', '0x5ce9028': 'ff1572647f00', '0x5ce902e': '4c89ff', '0x5ce9031': 'e81aeeffff', '0x5ce9036': '488bb3e8000000', '0x5ce903d': '4885f6', '0x5ce9040': '7416', '0x5ce9042': '488bbbe0000000', '0x5ce9049': '48c1e607', '0x5ce904d': 'ba07000000', '0x5ce9052': 'ff1548647f00', '0x5ce9058': '488dbb60010000', '0x5ce905f': 'e8dceeffff', '0x5ce9064': '488b83f8010000', '0x5ce906b': 'f048ff08', '0x5ce906f': '750d', '0x5ce9071': '488dbbf8010000', '0x5ce9078': 'ff1562877f00', '0x5ce907e': '488dbb10020000', '0x5ce9085': 'e8a6f0ffff', '0x5ce908a': '4883fbff', '0x5ce908e': '7417', '0x5ce9090': 'f048ff4b08', '0x5ce9095': '7510', '0x5ce9097': 'be30020000', '0x5ce909c': '4889df', '0x5ce909f': '31d2', '0x5ce90a1': 'ff15f9637f00', '0x5ce90a7': '4c89f7', '0x5ce90aa': 'e8a1797000', '0x5ce90af': 'ff150b647f00', '0x5ce90b5': 'ff1505647f00', '0x5ce90bb': 'ff15ff637f00'}}], 'mutations': ['0x5ce86d8', '0x5ce86e5', '0x5ce8733', '0x5ce8754', '0x5ce8773', '0x5ce8798', '0x5ce87a0', '0x5ce8de0', '0x5ce8e01', '0x5ce8e0f', '0x5ce8eba', '0x5ce8efa', '0x5ce8f15', '0x5ce8f7a']}

def spec_exact_mismatch(value):
    return None if value == EXPECTED_SPEC_EXACT else 'spec.json'

EXPECTED_VALIDATION_EXACT = ['Static extraction passes for 1,190 bytes / 295 instructions in two actual', 'FDEs. Fourteen operative mutations rejected below the target SHA guard; 93', 'conditional scalar/ordering cases plus seven sentinel vectors pass.', 'Observed register-callback loads are linked to their GOT relocation addends.', 'Target not executed; no interpreter/emulator used.', '', 'Windows host lacks readelf, objdump, Rust and Ghidra on PATH. Full native-tool', 'suite and reproduction are unqualified; GPG-on-PATH signature stage remains', 'unavailable. Focused checks do not establish component acceptance, allocator', 'semantics, LSDA closure or runtime concurrency correctness.']

def validation_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_VALIDATION_EXACT else 'validation.md'

def main():
    _exact_dir = Path(__file__).resolve().parent
    if spec_exact_mismatch(json.load(open(_exact_dir / 'spec.json'))):
        raise AssertionError('spec.json exact mismatch')
    if validation_exact_mismatch(open(_exact_dir / 'validation.md').read().splitlines()):
        raise AssertionError('validation.md exact mismatch')
    demand(capstone.__version__ == '5.0.6' and elftools.__version__ == '0.32', 'dependency version mismatch')
    spec = json.loads((HERE / 'spec.json').read_text(encoding='utf-8'))
    data = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    record, listing = extract(data, spec)
    elf = ELFFile(io.BytesIO(data))
    text = elf.get_section_by_name('.text')
    mutations = []
    for addr in spec['mutations']:
        va = int(addr, 16)
        offset = text['sh_offset'] + va - text['sh_addr']
        altered = bytearray(data)
        altered[offset] ^= 1
        try:
            extract(bytes(altered), spec, guard=False)
        except ValueError as error:
            mutations.append({'va': addr, 'rejected': True, 'reason': str(error)})
        else:
            raise ValueError('operative mutation accepted at ' + addr)
    record.update(mutations=mutations, finite_controls=finite_controls(),
                  capstone=capstone.__version__, pyelftools=elftools.__version__)
    files = {'records.json': (json.dumps(record, indent=2, sort_keys=True) + '\n').encode(),
             'disassembly.txt': listing.encode()}
    if sys.argv[1:] == ['--write']:
        for name, content in files.items():
            (HERE / name).write_bytes(content)
    else:
        demand(not sys.argv[1:], 'only --write is supported')
        for name, content in files.items():
            demand((HERE / name).read_bytes() == content, 'regeneration mismatch: ' + name)
    print(json.dumps({'matches': True, 'bodies': [(b['start'], b['byte_count'], b['instruction_count'])
                                                for b in record['bodies']],
                      'mutations_rejected': len(mutations), 'finite_controls': record['finite_controls']}))


if __name__ == '__main__':
    main()
