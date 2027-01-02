#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Offline compiler/link comparison; never executes a linked image."""
import copy
import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
import tempfile
from elftools.elf.elffile import ELFFile

P = Path(__file__).resolve().parent
ROOT = P.parents[2]
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
FLAGS = ['--edition=2024', '-C', 'opt-level=3', '-C', 'lto=thin', '-C', 'codegen-units=16']

def sha(b):
    return hashlib.sha256(b).hexdigest()

def run(args):
    return subprocess.check_output(args, cwd=ROOT, text=True, stderr=subprocess.STDOUT)

def inspect(path):
    raw = path.read_bytes()
    elf = ELFFile(io.BytesIO(raw))
    dyn = elf.get_section_by_name('.dynamic')
    tags = {t.entry.d_tag: t.entry.d_val for t in dyn.iter_tags() if t.entry.d_tag != 'DT_NEEDED'}
    secs = {}
    for name in ['.init', '.fini']:
        sec = elf.get_section_by_name(name)
        secs[name] = dict(va=sec['sh_addr'], offset=sec['sh_offset'], size=sec['sh_size'], flags=sec['sh_flags'], raw=sec.data().hex())
    init = secs['.init']
    # Resolve the complete RIP-relative operand, independently in each image.
    slot = init['va'] + 15 + struct.unpack_from('<i', bytes.fromhex(init['raw']), 11)[0]
    relsec = elf.get_section_by_name('.rela.dyn')
    symtab = elf.get_section(relsec['sh_link'])
    refs = []
    for rel in relsec.iter_relocations():
        if rel['r_offset'] == slot:
            sym = symtab.get_symbol(rel['r_info_sym'])
            refs.append(dict(slot=slot, type=rel['r_info_type'], addend=rel['r_addend'], name=sym.name,
                             bind=sym['st_info']['bind'], shndx=sym['st_shndx'], value=sym['st_value']))
    segments = list(elf.iter_segments())
    relro = [(s['p_vaddr'], s['p_vaddr']+s['p_memsz']) for s in segments if s['p_type'] == 'PT_GNU_RELRO']
    initloads = [s for s in segments if s['p_type']=='PT_LOAD' and s['p_vaddr'] <= init['va'] and init['va']+init['size'] <= s['p_vaddr']+s['p_filesz']]
    if not (len(initloads) == 1 and initloads[0]['p_flags'] & 1):
        raise AssertionError()
    return dict(sha256=sha(raw), elf_type=elf['e_type'], machine=elf['e_machine'], sections=secs,
                init_tag=tags['DT_INIT'], fini_tag=tags['DT_FINI'], gmon=refs,
                flags=tags.get('DT_FLAGS',0), flags1=tags.get('DT_FLAGS_1',0), relro=relro,
                gmon_in_relro=any(a <= slot and slot+8 <= b for a,b in relro),
                needed=[t.needed for t in dyn.iter_tags() if t.entry.d_tag=='DT_NEEDED'],
                comment=elf.get_section_by_name('.comment').data().decode().split('\0'))

def validate_init(record):
    s = record['sections']['.init']
    b = bytes.fromhex(s['raw'])
    if not (s['size'] == len(b) == 27 and s['flags'] == 6):
        raise AssertionError()
    if not (record['init_tag'] == s['va']):
        raise AssertionError()
    # Entire section shape, including endbr, stack pairing, null guard and RET.
    if not (b[:11] == bytes.fromhex('f30f1efa4883ec08488b05')):
        raise AssertionError()
    if not (b[15:] == bytes.fromhex('4885c07402ffd04883c408c3')):
        raise AssertionError()
    if not (len(record['gmon']) == 1):
        raise AssertionError()
    r = record['gmon'][0]
    slot = s['va']+15+struct.unpack_from('<i', b, 11)[0]
    if not (r == dict(slot=slot, type=6, addend=0, name='__gmon_start__', bind='STB_WEAK', shndx='SHN_UNDEF', value=0)):
        raise AssertionError()
    return b[:11]+b[15:]

def compare_init(a, b):
    # No byte transplant: compare separately linked images, retaining raw bytes.
    if not (validate_init(a) == validate_init(b)):
        raise AssertionError()
    x, y = (bytes.fromhex(r['sections']['.init']['raw']) for r in (a,b))
    return dict(raw_equal=x==y, normalized_equal=True, operand_only_mask=[11,12,13,14],
                unequal_offsets=[i for i in range(len(x)) if x[i]!=y[i]])

def compare_fini(a,b):
    # Held out from startup matching: complete raw equality, no relocation masks.
    for r in (a,b):
        s=r['sections']['.fini']
        if not (r['fini_tag']==s['va'] and s['flags']==6):
            raise AssertionError()
        if not (s['size']==len(bytes.fromhex(s['raw']))==13):
            raise AssertionError()
    if not (a['sections']['.fini']['raw']==b['sections']['.fini']['raw']):
        raise AssertionError()
    return dict(raw_equal=True, bytes=13, masks=[])

def hardening(r):
    return r['elf_type']=='ET_DYN' and bool(r['flags1'] & 0x8000000) and bool((r['flags'] & 8) or (r['flags1'] & 1)) and r['gmon_in_relro']

def rejects(fn):
    try:
        fn()
    except AssertionError:
        return
    raise AssertionError('corruption was accepted')

def controls(target, candidate):
    for name, fn in [('.init',compare_init),('.fini',compare_fini)]:
        body=bytes.fromhex(candidate['sections'][name]['raw'])
        for i in range(len(body)):
            c=copy.deepcopy(candidate)
            changed=bytearray(body); changed[i]^=1
            c['sections'][name]['raw']=changed.hex()
            rejects(lambda:fn(target,c))
    for key, value in [('type',7),('name','wrong_symbol'),('bind','STB_GLOBAL'),('shndx',1),('addend',1),('slot',0)]:
        c=copy.deepcopy(candidate); c['gmon'][0][key]=value
        rejects(lambda:compare_init(target,c))
    for name, fn, tag in [('.init',compare_init,'init_tag'),('.fini',compare_fini,'fini_tag')]:
        for delta in [-1,1]:
            c=copy.deepcopy(candidate); c['sections'][name]['size']+=delta
            rejects(lambda:fn(target,c))
        c=copy.deepcopy(candidate); c[tag]+=1
        rejects(lambda:fn(target,c))
    return dict(single_byte_mutations_rejected=40, relocation_mutations_rejected=6,
                extent_and_tag_mutations_rejected=6)

def main():
    target_path=ROOT/'artifacts/node/115/hl-node'
    if not (sha(target_path.read_bytes())==DIGEST):
        raise AssertionError()
    version=run(['rustc','-Vv'])
    if not ('rustc 1.95.0 (59807616e ' in version):
        raise AssertionError()
    target=inspect(target_path)
    # Build twice without reading any target addresses into compiler options.
    with tempfile.TemporaryDirectory(prefix='.replay-',dir=P) as tmp:
        tmp=Path(tmp)
        records=[]
        for name, extra in [('first',[]),('repeat',[]),('no_relro',['-C','relro-level=off'])]:
            output=tmp/name
            args=['rustc',*FLAGS,*extra,str(P/'probe.rs'),'-o',str(output)]
            run(args)
            records.append(inspect(output))
        a,b,c=records
        if not (a['sha256']==b['sha256']):
            raise AssertionError('repeat link is not deterministic')
        comparison=compare_init(target,a)
        held_out=compare_fini(target,a)
        if not (hardening(target) and hardening(a) and not hardening(c)):
            raise AssertionError()
        alternative=dict(init=compare_init(target,c), fini=compare_fini(target,c),hardening=hardening(c))
        result=dict(target_digest=DIGEST, rustc=version, cc=run(['cc','--version']).splitlines()[0],
                    readelf=run(['readelf','--version']).splitlines()[0],
                    python=run(['python3','--version']).strip(),
                    build_flags=FLAGS, target=target, candidate=a, no_relro=c,
                    repeated_elf_equal=True, init=comparison, held_out_fini=held_out,
                    independent_settings_control=alternative, corruptions=controls(target,a))
        snapshot=P/'observations.json'
        if snapshot.exists():
            if not (json.loads(json.dumps(result)) == json.loads(snapshot.read_text())):
                raise AssertionError('recorded replay result changed')
        print(json.dumps(result,indent=2,sort_keys=True))

if __name__=='__main__':
    main()
