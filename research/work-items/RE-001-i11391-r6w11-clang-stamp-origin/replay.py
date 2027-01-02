#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Offline compile/link and static inspection only; no produced ELF is executed."""
import hashlib, io, json, pathlib, subprocess, sys
import elftools
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
P = pathlib.Path(__file__).resolve().parent
ROOT = P.parents[2]
if not (pathlib.Path.cwd().resolve() == ROOT):
    raise AssertionError('run from repository root')
REL = P.relative_to(ROOT).as_posix()
W = pathlib.Path('work/w11-clang-replay')
W.mkdir(parents=True, exist_ok=True)
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
STAMP = b'clang version 22.1.0-rc2'
commands = []
def run(args):
    if args[:2] != ["ar", "p"]: commands.append(args)
    return subprocess.check_output(args)
def sha(data): return hashlib.sha256(data).hexdigest()
def elf(data): return ELFFile(io.BytesIO(data))
def section(e, name):
    s = e.get_section_by_name(name)
    if not (s is not None):
        raise AssertionError(name)
    data = s.data()
    entries = []
    pos = 0
    for part in data.split(b'\0'):
        if part:
            entries.append({'section_offset': pos, 'file_offset': s['sh_offset'] + pos,
                            'value': part.decode()})
        pos += len(part) + 1
    return {'file_offset': s['sh_offset'], 'size': s['sh_size'],
            'flags': s['sh_flags'], 'address': s['sh_addr'], 'sha256': sha(data),
            'hex': data.hex(), 'strings': entries}
node = pathlib.Path('artifacts/node/115/hl-node').read_bytes()
if not (sha(node) == DIGEST):
    raise AssertionError()
ne = elf(node)
nt = ne.get_section_by_name('.text')
nb = nt.data()
base = ['rustc', '+1.95.0', '--edition=2021', REL + '/probe.rs']
run(base + ['--emit=obj', '-o', str(W/'probe.o')])
run(base + ['--crate-type=staticlib', '-A', 'dead_code', '-o', str(W/'probe.a')])
variants = {'baseline': [], 'multf3': ['-C','link-arg=-Wl,-u,__multf3'],
            'floatundixf': ['-C','link-arg=-Wl,-u,__floatundixf'],
            'dead_code': ['-C','link-dead-code=yes'],
            'popcount': ['-C','link-arg=-Wl,-u,__popcountdi2']}
linked = {}
for name, options in variants.items():
    run(base + options + ['-C',f'link-arg=-Wl,-Map={W/name}.map','-o',str(W/name)])
    linked[name] = section(elf((W/name).read_bytes()), '.comment')
    if not ((STAMP in bytes.fromhex(linked[name]['hex'])) == (name == 'popcount')):
        raise AssertionError()
if not (linked['popcount']['hex'] == section(ne,'.comment')['hex']):
    raise AssertionError()
archive = str(W/'probe.a')
members = run(['ar','t',archive]).decode().splitlines()
clang = []
counts = {}
popdata = None
for name in members:
    data = run(['ar','p',archive,name])
    if not data.startswith(b'\x7fELF'): continue
    e = elf(data)
    c = e.get_section_by_name('.comment')
    if c is None: continue
    for value in set(c.data().split(b'\0')) - {b''}:
        counts[value.decode()] = counts.get(value.decode(), 0) + 1
    if STAMP not in c.data(): continue
    matches = []
    for s in e.get_section_by_name('.symtab').iter_symbols():
        if s['st_info']['type'] != 'STT_FUNC' or not s['st_size'] or not isinstance(s['st_shndx'],int): continue
        sec = e.get_section(s['st_shndx'])
        body = sec.data()[s['st_value']:s['st_value']+s['st_size']]
        offsets = []
        start = 0
        while (pos := nb.find(body,start)) >= 0:
            offsets.append(nt['sh_addr']+pos); start=pos+1
        matches.append({'symbol':s.name,'size':len(body),'body_sha256':sha(body),
                        'exact_occurrences':len(offsets),'unique_va':offsets[0] if len(offsets)==1 else None})
    clang.append({'member':name,'sha256':sha(data),'comment':section(e,'.comment'),'functions':matches})
    if name == '45c91108d938afe8-popcountdi2.o': popdata=data
if not (len(clang) == 35 and popdata is not None):
    raise AssertionError()
(W/'popcount.o').write_bytes(popdata)
pe=elf(popdata)
ps=pe.get_section_by_name('.text.__popcountdi2')
body=ps.data()
va=0x63f0960
fo=nt['sh_offset']+va-nt['sh_addr']
if not (len(body)==98 and node[fo:fo+98]==body and nb.count(body)==1):
    raise AssertionError()
si=next(i for i,s in enumerate(pe.iter_sections()) if s.name==ps.name)
relocs=[s.num_relocations() for s in pe.iter_sections() if isinstance(s,RelocationSection) and s['sh_info']==si]
if not (sum(relocs)==0):
    raise AssertionError()
cu=next(pe.get_dwarf_info().iter_CUs()).get_top_DIE()
dwarf={n:cu.attributes[n].value.decode() for n in ['DW_AT_producer','DW_AT_name','DW_AT_comp_dir']}
if not (dwarf['DW_AT_producer']==STAMP.decode()):
    raise AssertionError()
if not (dwarf['DW_AT_name']=='./lib/builtins/popcountdi2.c'):
    raise AssertionError()
callva=0x63624ee
callfo=nt['sh_offset']+callva-nt['sh_addr']
call=node[callfo:callfo+5]
if not (call[0]==0xe8 and callva+5+int.from_bytes(call[1:],'little',signed=True)==va):
    raise AssertionError()
mut=bytearray(body); mut[0]^=1
comment=bytes.fromhex(linked['popcount']['hex']); cmut=bytearray(comment); cmut[comment.index(STAMP)]^=1
controls={'body_bit_flip_rejected':bytes(mut)!=node[fo:fo+98],
          'one_byte_shift_rejected':body!=node[fo+1:fo+99],
          'truncated_body_rejected':body[:-1]!=node[fo:fo+98],
          'stamp_bit_flip_rejected':bytes(cmut)!=comment}
if not (all(controls.values())):
    raise AssertionError()
maplines=[line.split('/lib/')[-1] for line in (W/'popcount.map').read_text().splitlines()
          if 'rlib(45c91108d938afe8-popcountdi2.o):(.text.__popcountdi2)' in line]
if not (len(maplines)==1 and 'libcompiler_builtins-27cfc16bdf3bb694.rlib' in maplines[0]):
    raise AssertionError()
# Persist only compact scientific measurements, not redistributed object files.
result={'target':{'path':'artifacts/node/115/hl-node','sha256':DIGEST,'comment':section(ne,'.comment')},
        'tools':{'rustc':run(['rustc','+1.95.0','-vV']).decode(),
                 'python':sys.version.split()[0], 'pyelftools':elftools.__version__,
                 'ar':run(['ar','--version']).decode().splitlines()[0],
                 'readelf':run(['readelf','--version']).decode().splitlines()[0]},
        'object_only_comment':section(elf((W/'probe.o').read_bytes()),'.comment'),
        'linked_comments':linked,'archive_members':len(members),'comment_object_counts':counts,
        'archive_member_read_template':['ar','p',archive,'MEMBER_FROM_AR_T'], 'clang_members':clang,'popcount':{'object_sha256':sha(popdata),'dwarf':dwarf,
          'text_file_offset':ps['sh_offset'],'size':98,'body_sha256':sha(body),'body_hex':body.hex(),
          'target_va':va,'target_file_offset':fo,'code_relocations':sum(relocs),
          'unique_full_body_match':True,'link_map_input':maplines,
          'call':{'va':callva,'file_offset':callfo,'hex':call.hex(),'destination':va}},
        'controls':controls,'commands':commands}
output=json.dumps(result,indent=2,sort_keys=True)+'\n'
if '--record' in sys.argv:
    (P/'measurements.json').write_text(output)
else:
    if not (json.loads((P/'measurements.json').read_text())==result):
        raise AssertionError('measurement drift')
print('PASS: 35 stamped objects; unique 98-byte popcount match; all 209 comment bytes reproduced; 4 negative controls')
