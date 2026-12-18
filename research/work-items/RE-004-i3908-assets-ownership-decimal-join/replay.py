#!/usr/bin/env python3
"""Static decimal join data binding; never loads or executes target code. MIT."""
from pathlib import Path
import hashlib
import io
import json
import struct
import subprocess
import sys
import tempfile

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from x86_115 import Image

DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, END = 0x5c45d60, 0x5c46179
CS = Cs(CS_ARCH_X86, CS_MODE_64)
sha = lambda b: hashlib.sha256(b).hexdigest()

def require(ok, message):
    if not ok:
        raise AssertionError(message)

def reject(fn):
    try:
        fn()
    except AssertionError:
        return
    raise AssertionError('negative control accepted')

def case_kind(body, offset):
    ins = [i for i in CS.disasm(body[offset:], offset) if i.mnemonic != 'nop'][:12]
    require(ins[0].mnemonic == 'cmp' and ins[0].op_str == 'qword ptr [rsp + 8], 1', 'case entry')
    require(ins[1].mnemonic == 'je', 'single item bypass')
    if ins[2].mnemonic == 'xor' and ins[2].op_str == 'ebx, ebx':
        return 0
    if ins[2].mnemonic == 'mov' and ins[2].op_str.startswith('rbp, qword ptr [rip'):
        return 5  # generic separator length > 4, outside the five-entry table
    require(ins[2].mnemonic == 'mov' and ins[2].op_str.startswith('rbx, qword ptr [rip'), 'copy import')
    op = ins[3]
    if op.mnemonic == 'test' and op.op_str in ('r14, r14', 'r12, r12'):
        return 1
    require(op.mnemonic == 'cmp' and op.op_str in [f'{reg}, {n}' for reg in ('r14', 'r12') for n in (2,3,4)], 'separator width guard')
    return int(op.op_str[-1])

version = subprocess.check_output(['rustc', '--version'], text=True).strip()
require(version.startswith('rustc 1.95.0 '), 'pinned compiler required')
(ROOT / 'work').mkdir(exist_ok=True)
with tempfile.TemporaryDirectory(prefix='decimal-join-', dir=ROOT / 'work') as tmp:
    objects = []
    for n in range(2):
        obj = Path(tmp) / f'join{n}.o'
        subprocess.run(['rustc', '--edition=2021', '-C', 'opt-level=3', '-C', 'overflow-checks=yes',
                        '--emit=obj', 'join.rs', '-o', str(obj)], cwd=HERE, check=True)
        objects.append(obj.read_bytes())
require(objects[0] == objects[1], 'two object builds differ')
e = ELFFile(io.BytesIO(objects[0]))
source = e.get_section_by_name('.text.decimal_join').data()
source_table = e.get_section_by_name('.rela.rodata.decimal_join')
symbols = e.get_section(source_table['sh_link'])
source_cases = []
for r in source_table.iter_relocations():
    sym = symbols.get_symbol(r['r_info_sym'])
    require(e.get_section(sym['st_shndx']).name == '.text.decimal_join', 'local table ownership')
    require(r['r_info_type'] == 2, 'PC32 table entry')
    off = sym['st_value'] + r['r_addend'] - r['r_offset']
    source_cases.append((r['r_offset']//4, off, case_kind(source, off)))
require([x[0] for x in source_cases] == list(range(5)), 'table extent')
require([x[2] for x in source_cases] == list(range(5)), 'separator order')

# Existing public-source candidate: no target text is read to predict the table.
base = ROOT / 'research/work-items/RE-002-node115-thinlto-external-slots-link'
record = json.loads((base / 'linked-comparison.json').read_text())['records'][704]
require((record['start'], record['end']) == (START, END), 'candidate bounds')
candidate = (base / 'linked-code.bin').read_bytes()[record['source_offset']:record['source_offset']+END-START]
require(sha(candidate) == record['source_body_sha256'], 'source digest')
cases = {}
for ins in CS.disasm(candidate, 0):
    if ins.mnemonic == 'cmp' and ins.op_str == 'qword ptr [rsp + 8], 1':
        kind = case_kind(candidate, ins.address)
        require(kind not in cases, 'ambiguous local case')
        cases[kind] = ins.address
require(set(cases) == set(range(6)), 'five table cases and generic fallback')
destinations = [START + cases[kind] for _, _, kind in source_cases]
blob = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
require(sha(blob) == DIGEST, 'target digest')
image = Image(blob)
require(image.exact_fde(START) == (START, END), 'exact FDE')
ro = image.named['.rodata']
rodata = blob[ro['offset']:ro['offset']+ro['size']]

def find_tables(dest):
    hits = []
    for off in range(0, len(rodata)-20+1, 4):
        addr = ro['address'] + off
        if struct.unpack_from('<i', rodata, off)[0] + addr != dest[0]:
            continue
        if [v + addr for v in struct.unpack_from('<5i', rodata, off)] == dest:
            hits.append(addr)
    return hits

hits = find_tables(destinations)
require(len(hits) == 1, 'unique five-entry table')
table = hits[0]
require(find_tables([destinations[1], destinations[0], *destinations[2:]]) == [], 'swapped cases accepted')
require(find_tables([destinations[0]+1, *destinations[1:]]) == [], 'nonboundary case accepted')
field = next(r for r in record['relocations'] if r['offset'] == 329)
require(field == {'addend': -4, 'kind': 2, 'offset': 329, 'width': 4}, 'archived field')
placed = bytearray(candidate)
placed[329:333] = struct.pack('<i', table - (START+333))
remaining = [r for r in record['relocations'] if r != field]
masked = {i for r in remaining for i in range(r['offset'],r['offset']+r['width'])}
target = blob[image.offset(START):image.offset(START)+END-START]
require(sha(target) == record['target_body_sha256'], 'target body')
def compare(c):
    require(len(c) == len(target), 'whole extent')
    require(all(a == b for i,(a,b) in enumerate(zip(c,target)) if i not in masked), 'unmasked comparison')
compare(placed)
for i in range(329,333):
    bad = bytearray(placed); bad[i] ^= 1
    reject(lambda: compare(bad))
reject(lambda: compare(placed[:-1]))
reject(lambda: compare(placed+b'\0'))
actual_table = rodata[table-ro['address']:table-ro['address']+20]
for i in range(20):
    bad = bytearray(actual_table); bad[i] ^= 1
    reject(lambda: require([v+table for v in struct.unpack('<5i',bad)] == destinations, 'table mutation'))

# Exact wrapper and selected call/dataflow evidence, separately from placement.
wa, we = image.exact_fde(0x5c449c0)
require(we == 0x5c44b3f, 'wrapper FDE')
wrapper = blob[image.offset(wa):image.offset(wa)+we-wa]
ins = {i.address: i for i in CS.disasm(wrapper,wa)}
contracts = {
    0x5c44a48: ('mov','qword ptr [rsp + 0x18], r15'),
    0x5c44a4d: ('mov','qword ptr [rsp + 0x20], r12'),
    0x5c44a52: ('mov','qword ptr [rsp + 0x28], r13'),
    0x5c44a57: ('mov','qword ptr [rsp + 0x30], rax'),
    0x5c44a69: ('mov','edx, 2'), 0x5c44a6e: ('mov','ecx, 1'),
    0x5c44a73: ('xor','r8d, r8d'), 0x5c44a76: ('call',hex(START)),
    0x5c44a7b: ('mov','r15, qword ptr [rsp + 0x80]'),
    0x5c44a83: ('mov','r12, qword ptr [rsp + 0x88]'),
    0x5c44a8b: ('mov','rbp, qword ptr [rsp + 0x90]'),
    0x5c44a9c: ('mov','rdi, r13'), 0x5c44aca: ('mov','rdi, r12'),
    0x5c44acd: ('mov','rsi, r15'), 0x5c44ad2: ('mov','ebx, eax'),
    0x5c44ada: ('mov','eax, ebx'),
}
for va, expected in contracts.items():
    require((ins[va].mnemonic,ins[va].op_str) == expected, f'wrapper contract {va:x}')
rel = {s:a for s,t,a,y in image.relocations() if t == 8}
refs = {}
for va, slot in [(0x5c44aa1,0x64df4a0),(0x5c44ad4,0x64df4a0),
                 (0x5c44b31,0x64df4a0),(0x5c44abf,0x64dfa00)]:
    i=ins[va]
    require(i.mnemonic == 'call' and i.bytes[:2] == b'\xff\x15', 'indirect call')
    require(va+i.size+struct.unpack('<i',i.bytes[-4:])[0] == slot, 'slot binding')
    refs[hex(va)] = {'slot':hex(slot),'relative_addend':hex(rel[slot])}

# Validate all statically encoded intra-function branch edges against decoded starts.
decoded = list(CS.disasm(target, START))
require(sum(i.size for i in decoded) == END-START, 'complete instruction decode')
boundaries = {i.address for i in decoded}
edges = []
for i in decoded:
    if i.mnemonic.startswith('j') and i.op_str.startswith('0x'):
        dest = int(i.op_str,16)
        require(dest in boundaries, 'CFG edge lands outside an instruction boundary')
        edges.append([hex(i.address),hex(dest)])
require(set(destinations) <= boundaries, 'jump table destinations are boundaries')
raw_sites = [0x5c45d73,0x5c45d76,0x5c45d92,0x5c45d95,0x5c45db9,
             0x5c45dc1,0x5c45ddc,0x5c45ddf,0x5c45dec,0x5c45df3,
             0x5c45dfb,0x5c45e1a,0x5c45e82,0x5c45e9c,0x5c45ea0,
             0x5c45ea6,0x5c45ead,0x5c45eb1,0x5c45eb9,0x5c45ee7,
             0x5c460e5,0x5c460f2,0x5c460f6,0x5c460fb,0x5c4616b]
by_addr = {i.address:i for i in decoded}
raw = {hex(a):[by_addr[a].bytes.hex(),by_addr[a].mnemonic,by_addr[a].op_str] for a in raw_sites}
report = {
 'selected_raw_instructions':raw, 'direct_cfg_edges':edges,
 'target_sha256':DIGEST, 'rustc':version,
 'source_adapter_sha256':sha((HERE/'join.rs').read_bytes()),
 'fresh_source_body_sha256':sha(source), 'fresh_source_length':len(source),
 'fresh_builds_equal':True, 'fresh_source_table_cases':[list(x) for x in source_cases],
 'candidate_body_sha256':sha(candidate), 'target_body_sha256':sha(target),
 'target_fde':[hex(START),hex(END)],
 'table_va':hex(table),'table_sha256':sha(actual_table),
 'case_targets':[hex(x) for x in destinations],
 'table_entries_hex':actual_table.hex(),
 'placed_field':329,'remaining_masked_fields':remaining,
 'compared_unmasked_bytes':len(target)-len(masked),
 'raw_equal_before':sum(a==b for a,b in zip(candidate,target)),
 'raw_equal_after':sum(a==b for a,b in zip(placed,target)),
 'placed_body_sha256':sha(placed),
 'wrapper_fde':[hex(wa),hex(we)], 'wrapper_body_sha256':sha(wrapper),
 'wrapper_contracts':{hex(a):list(v) for a,v in contracts.items()}, 'wrapper_calls':refs,
 'negative_controls':{'case_swap':1,'nonboundary_case':1,'table_byte_flips':20,
                      'displacement_byte_flips':4,'body_extent':2},
 'limitations':['fresh source 1056 bytes differs from 1049-byte target; no fresh whole-body match',
                'five archived relocation fields remain masked',
                'no captured target execution or full-component gate claim']
}
expected = HERE / 'observations.json'
if expected.exists() and expected.stat().st_size:
    require(json.loads(expected.read_text()) == report, 'observation snapshot drift')
print(json.dumps(report,indent=2))
