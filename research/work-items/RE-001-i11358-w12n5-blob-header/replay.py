#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Offline semantic replay; never loads or executes the captured ELF."""
from pathlib import Path
import hashlib, io, json, random, struct, subprocess, tempfile
from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import CallFrameInfo
import elftools, capstone
P = Path(__file__).resolve().parent
R = P.parents[2]
V = R / 'src/node115-db/vendor/librocksdb-sys-0.11.0+8.1.1/rocksdb'
def sha(b): return hashlib.sha256(b).hexdigest()
def run(args, **kw): return subprocess.check_output([str(a) for a in args], **kw)
def require(ok, why):
    if not ok: raise AssertionError(why)
def validate_target(data):
    record=json.loads((P/'target.json').read_text())
    require(sha(data)==record['sha256'], 'artifact digest')
    e=ELFFile(io.BytesIO(data))
    def body(va,n):
        s=next(s for s in e.iter_segments() if s['p_type']=='PT_LOAD' and s['p_vaddr']<=va and va+n<=s['p_vaddr']+s['p_filesz'])
        o=s['p_offset']+va-s['p_vaddr']; return data[o:o+n]
    b=body(record['start'],record['end']-record['start'])
    require(sha(b)==record['body_sha256'], 'decoder body')
    require(b==bytes.fromhex((P/'target.hex').read_text()), 'retained decoder bytes')
    for s in record['strings']:
        require(body(s['va'],len(bytes.fromhex(s['hex'])))==bytes.fromhex(s['hex']), 'literal')
    section=e.get_section_by_name('.eh_frame')
    cfi=CallFrameInfo(io.BytesIO(section.data()), section['sh_size'],section['sh_addr'], e.get_dwarf_info().structs, for_eh_frame=True)
    fde=cfi._parse_entry_at(record['fde']['entry_offset'])
    require(fde['initial_location']==record['start'] and fde['address_range']==285, 'FDE extent')
    caller=json.loads((P/'caller.json').read_text())
    require(sha(body(caller['start'],caller['end']-caller['start']))==caller['sha256'], 'caller body')
    for call in caller['calls']:
        raw=body(call['va'],5)
        require(raw.hex()==call['bytes'] and call['va']+5+struct.unpack('<i',raw[1:])[0]==record['start'],'direct caller')
    return b

def fixture_set():
    rng=random.Random(0x1155db6160)
    cases=[]
    def add(b,group):
        initial=(rng.getrandbits(32),rng.getrandbits(32),rng.randrange(256),rng.randrange(2),rng.getrandbits(64),rng.getrandbits(64))
        cases.append((initial,bytes(b),group))
    def header(magic=0x248f37,version=1,cf=0xdeadbeef,flags=1,compression=0,lo=2,hi=3):
        return struct.pack('<IIIBBQQ',magic,version,cf,flags,compression,lo,hi)
    for flag in range(256):
        for codec in range(256):
            add(header(flags=flag,compression=codec,lo=(1<<64)-1,hi=0),'flags-codecs')
    valid=header()
    for n in range(65):
        add((valid+bytes(65))[:n],'lengths')
    for i in range(30):
        for byte in range(256):
            b=bytearray(valid);b[i]=byte;add(b,'byte-perturbations')
    for magic in [0,1,0xffffffff,0x248f37]:
        for version in [0,1,2,0xffffffff]:
            for cf in [0,1,0xffffffff]: add(header(magic,version,cf),'error-precedence')
    for lo in [0,1,2**32-1,2**32,2**63,2**64-1]:
        for hi in [0,1,2**32-1,2**32,2**63,2**64-1]: add(header(lo=lo,hi=hi),'expiration-edges')
    for _ in range(4096):
        b=bytearray(rng.randbytes(30))
        b[:8]=struct.pack('<II',0x248f37,1)
        add(b,'random-valid')
    for _ in range(2048): add(rng.randbytes(rng.randrange(65)),'random-malformed')
    return cases

def main():
    print('target a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', flush=True)
    for cmd in [['rustc','+1.95.0','--version'],['g++','--version'],['objdump','--version'],['python3','--version']]:
        print(run(cmd,text=True).splitlines()[0], flush=True)
    print('pyelftools',elftools.__version__,'capstone',capstone.__version__, flush=True)
    artifact=(R/'artifacts/node/115/hl-node').read_bytes()
    target=validate_target(artifact)
    bad=bytearray(artifact); bad[json.loads((P/'target.json').read_text())['file_offset']] ^= 1
    for name,data in [('target-byte-flip',bad),('truncated-target',artifact[:-1])]:
        try: validate_target(data)
        except AssertionError as error: print('negative control',name,': rejected;',error, flush=True)
        else: raise AssertionError('target corruption accepted')
    print('authenticated ELF, 285-byte FDE/body, four literals and BlobFileReader caller: PASS', flush=True)
    source_inputs=json.loads((P/'source-inputs.json').read_text())
    for name,digest in source_inputs.items(): require(sha((R/name).read_bytes())==digest,'source '+name)
    print('source input hashes:',len(source_inputs),'PASS', flush=True)
    cases=fixture_set()
    payload=''.join(' '.join(map(str,initial))+' '+(b.hex() or '-')+'\n' for initial,b,_ in cases).encode()
    print('fixture input sha256',sha(payload), flush=True)
    (P/'.scratch').mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=P/'.scratch') as temp:
        t=Path(temp)
        flags=['-std=c++17','-O2','-DNDEBUG','-DROCKSDB_PLATFORM_POSIX','-DROCKSDB_LIB_IO_POSIX','-DOS_LINUX','-ffunction-sections','-fdata-sections','-I',V,'-I',V/'include']
        run(['g++',*flags,P/'reference.cc',V/'db/blob/blob_log_format.cc',V/'util/status.cc','-Wl,--gc-sections','-o',t/'reference'])
        # Verify that the compiler's current local dependency closure remains pinned.
        import shlex
        for src in [P/'reference.cc',V/'db/blob/blob_log_format.cc',V/'util/status.cc']:
            dep=run(['g++',*flags,'-MM',src],text=True).replace('\\\n',' ')
            for name in shlex.split(dep.split(':',1)[1]):
                path=Path(name).resolve()
                if path==P/'reference.cc': continue
                require(str(path.relative_to(R)) in source_inputs,'unpinned source dependency')
        def build(src,out):
            run(['rustc','+1.95.0','--edition=2021','-C','opt-level=2','-C','debuginfo=0','--remap-path-prefix',str(R)+'=/repo',src,'-o',out])
        build(P/'candidate.rs',t/'candidate-a');build(P/'candidate.rs',t/'candidate-b')
        require((t/'candidate-a').read_bytes()==(t/'candidate-b').read_bytes(),'two-build binary identity')
        print('two Rust builds byte-identical:',sha((t/'candidate-a').read_bytes()), flush=True)
        expected=run([t/'reference'],input=payload)
        actual=run([t/'candidate-a'],input=payload)
        require(actual==expected,'reference/Rust semantic comparison')
        lines=actual.decode().splitlines();require(len(lines)==len(cases),'result count')
        from collections import Counter
        counts=Counter(group for _,_,group in cases)
        statuses=Counter(line.split('|')[1] for line in lines)
        print('comparison groups',json.dumps(dict(counts),sort_keys=True), flush=True)
        print('status counts',json.dumps(dict(statuses),sort_keys=True), flush=True)
        # Retain full raw streams locally; concise durable comparison output is replay.log.
        for name,data in [('fixtures.txt',payload),('reference.txt',expected),('rust.txt',actual)]:
            (P/'.scratch'/name).write_bytes(data)
        print('reference output sha256',sha(expected), flush=True)
        print('Rust output sha256',sha(actual), flush=True)
        print('all status/message/post-state comparisons:',len(cases),'PASS', flush=True)
        # Explicit anchors prevent a successful comparison alone hiding a harness mistake.
        def one(b):
            payload=('9 8 7 1 6 5 '+(b.hex() or '-')+'\n').encode()
            a=run([t/'candidate-a'],input=payload).decode().strip()
            require(a==run([t/'reference'],input=payload).decode().strip(),'anchor reference')
            return a
        require(one(b'')=='2 9 8 7 1 6 5|Corruption: Error while decoding blob log header: Unexpected blob file header size','short preserves state')
        require(one(struct.pack('<IIIBBQQ',0,2,42,0,255,99,3))=='2 2 42 7 1 6 5|Corruption: Error while decoding blob log header: Magic number mismatch','partial writes / precedence')
        require(one(struct.pack('<IIIBBQQ',0x248f37,1,42,254,255,99,3))=='0 1 42 255 0 99 3|OK','unknown codec / flags / reversed range accepted')
        print('three independently specified boundary/state anchors: PASS', flush=True)
        src=(P/'candidate.rs').read_text()
        mutations={
            'accept-trailing-byte':('bytes.len() != 30','bytes.len() < 30'),
            'wrong-magic':('[0x37, 0x8f, 0x24, 0]','[0x36, 0x8f, 0x24, 0]'),
            'accept-version-two':('self.version != 1','self.version != 2'),
            'all-flag-bits':('bytes[12] & 1 != 0','bytes[12] != 0'),
            'lose-partial-cf-write':('self.column_family = u32::from_le_bytes(bytes[8..12].try_into().unwrap());','self.column_family = 0;'),
        }
        for name,(old,new) in mutations.items():
            require(src.count(old)==1,'unique mutation site')
            f=t/(name+'.rs');f.write_text(src.replace(old,new));build(f,t/name)
            got=run([t/name],input=payload)
            mismatches=sum(a!=b for a,b in zip(got.splitlines(),expected.splitlines()))
            require(mismatches>0,'mutation undetected '+name)
            print('negative control',name,': rejected;',mismatches,'mismatches', flush=True)
        # Complete compiled Rust function extent, with no masks or truncation.
        with (t/'candidate-a').open('rb') as f:
            e=ELFFile(f); sym=next(s for s in e.get_section_by_name('.symtab').iter_symbols() if s.name=='decode')
            sec=e.get_section(sym['st_shndx']); off=sym['st_value']-sec['sh_addr']
            body=sec.data()[off:off+sym['st_size']]
        print('compiled Rust decode length',len(body),'sha256',sha(body), flush=True)
        print('target complete body length',len(target),'sha256',sha(target), flush=True)
        print('raw-equal',body==target,'normalization masks: none; C++ ABI/helper closure not reconstructed', flush=True)
    print('PASS: only locally compiled test executables ran; target ELF was parsed statically', flush=True)
if __name__=='__main__': main()
