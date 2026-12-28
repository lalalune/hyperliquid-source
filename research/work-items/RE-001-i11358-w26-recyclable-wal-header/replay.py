#!/usr/bin/env python3
"""Offline static authentication and source-only decoder comparison. MIT."""
import csv, hashlib, json, os, random, struct, subprocess, sys
from pathlib import Path
sys.dont_write_bytecode = True
ROOT=Path(__file__).resolve().parents[3]
os.chdir(ROOT)
P=Path(__file__).resolve().parent
W=ROOT/'work/w26-recyclable-wal'; W.mkdir(parents=True,exist_ok=True)
V=Path('src/node115-db/vendor/librocksdb-sys-0.11.0+8.1.1/rocksdb')
sha=lambda b:hashlib.sha256(b).hexdigest()
def run(args, **kw):
    return subprocess.check_output(args, text=True, **kw)
sys.path.insert(0,str(ROOT/'tools'))
from freeze_snapshot_115 import read_va
from elf_index import unwind_index
from fde_extents import eh_frame_records
import capstone
binary=Path('artifacts/node/115/hl-node').read_bytes()
assert sha(binary)=='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
sections, hdr=unwind_index(binary)
_, fdes=eh_frame_records(binary, sections)
indexed={(r['start'],r['fde']) for r in hdr}
bounds={(r['start'],r['end']) for r in fdes if (r['start'],r['fde']) in indexed}
ranges=[]
for packet in ['RE-009-wal-fragment-reader-115','RE-009-checkpoint-flush-or-wal-115']:
    for row in csv.DictReader((Path('research/work-items')/packet/'native.tsv').open(),delimiter='\t'):
        lo,hi=int(row['start'],16),int(row['end'],16)
        assert (lo,hi) in bounds
        assert sha(read_va(binary,lo,hi-lo))==row['sha256']
        ranges.append(row)
# Revalidate linked public-dependency bytes; this is not a Rust identity claim.
catalogue=json.loads(Path('research/byte-windows/dep-native-libraries-01.json').read_text(encoding="utf-8"))
linked=[]
for row in ranges:
    lo=int(row['start'],16); hi=int(row['end'],16)
    match=next(w for w in catalogue['windows'] if w['start']==lo)
    src=match['source']; image=Path(src['path']).read_bytes()
    code=image[src['offset']:src['offset']+src['length']]
    assert match['end']==hi and code==read_va(binary,lo,hi-lo)
    linked.append({'start':row['start'],'source':src,'equal_bytes':hi-lo})
# Verify new selected byte windows as well as previously established checkpoint path.
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
windows=[(0x5f01a63,0x5f01a9a),(0x5f01b30,0x5f01b60),(0x5f01cf3,0x5f01d55),(0x5f01d60,0x5f01d6e),(0x1696f03,0x1696f17),(0x61e6df7,0x61e6e0b),(0x5dd2edd,0x5dd2efa)]
raw=[]
for lo,hi in windows:
    for i in md.disasm(read_va(binary,lo,hi-lo),lo):
        raw.append(f'{i.address:x}\t{i.bytes.hex()}\t{i.mnemonic} {i.op_str}')
for packet in ['RE-009-checkpoint-flush-or-wal-115']:
    for line in (Path('research/work-items')/packet/'instructions.txt').read_text(encoding="utf-8").splitlines():
        addr, h, asm=line.split('\t',2); b=bytes.fromhex(h)
        assert read_va(binary,int(addr[:-1],16),len(b))==b
        raw.append(f'{addr[:-1]}\t{b.hex()}\t{asm}')
evidence='\n'.join(raw)+'\n'
if (P/'instructions.tsv').exists(): assert (P/'instructions.tsv').read_text(encoding="utf-8")==evidence
source=(V/'db/log_reader.cc').read_text(encoding="utf-8")
start=source.index('unsigned int Reader::ReadPhysicalRecord(')
end=source.index('    buffer_.remove_prefix(header_size + length);',start)
end+=len('    buffer_.remove_prefix(header_size + length);')
prefix=source[start:end]
# ReadMore is a no-more-input adapter; only the uncompressed physical prefix is used.
reference=prefix+'\n    result->bytes = std::string_view(header + header_size, length);\n    return type;\n  }\n}\n'
(W/'reference.cc').write_text((P/'reference.cc').read_text(encoding="utf-8").replace('// INSERT_PUBLIC_PREFIX',reference), encoding="utf-8")
run(['g++','-std=c++17','-O2','-Wall','-Wextra','-I'+str(V),'-I'+str(V/'include'),str(W/'reference.cc'),'-o',str(W/'reference')],stderr=subprocess.STDOUT)
run(['rustc','--edition=2024','-C','opt-level=2',str(P/'decoder.rs'),'-o',str(W/'decoder')],stderr=subprocess.STDOUT)
# Independent Python fixture writer, cross-checked by the public parser and RFC CRC vector.
def crc(b):
    c=0xffffffff
    for x in b:
        c^=x
        for _ in range(8): c=(c>>1)^(0x82f63b78 if c&1 else 0)
    return c^0xffffffff
assert crc(b'123456789')==0xe3069283
def frame(kind,log,payload):
    body=bytes([kind])+(struct.pack('<I',log) if 5<=kind<=8 else b'')+payload
    c=crc(body); masked=(((c>>15)|(c<<17))+0xa282ead8)&0xffffffff
    return struct.pack('<IH',masked,len(payload))+body
cases=[]
def add(name,log,b): cases.append((name,log,b))
for kind in range(1,9):
    for n in [0,1,17,255,256,32757]:
        p=bytes((i*37+11)%256 for i in range(n)); b=frame(kind,0x12345678,p)
        add(f'valid-{kind}-{n}',0x12345678,b)
        add(f'following-bytes-{kind}-{n}',0x12345678,b+b'next')
        add(f'crc-corruption-{kind}-{n}',0x12345678,bytes([b[0]^1])+b[1:])
        if n: add(f'payload-truncated-{kind}-{n}',0x12345678,b[:-1])
for kind in range(5,9):
    for log in [0,1,0xffffffff]:
        b=frame(kind,log,b'checkpoint')
        add(f'log-boundary-{kind}-{log}',log,b)
        add(f'old-{kind}-{log}',log^1,b)
        add(f'wide-expected-{kind}-{log}',log+(1<<32),b)
        add(f'old-before-length-{kind}-{log}',log^1,b[:11])
        add(f'old-before-crc-{kind}-{log}',log^1,bytes([b[0]^1])+b[1:])
    b=frame(kind,1,b'x')
    for n in range(12): add(f'header-boundary-{kind}-{n}',1,b[:n])
    for offset in range(len(b)):
        altered=bytearray(b); altered[offset]^=1
        # Keep the tag in this projection's explicitly selected 1..8 domain.
        if 1<=altered[6]<=8: add(f'byte-control-{kind}-{offset}',1,bytes(altered))
rng=random.Random(1135826)
for i in range(160):
    kind=rng.randrange(5,9); log=rng.getrandbits(32); n=rng.randrange(128)
    b=frame(kind,log,rng.randbytes(n)); add(f'seeded-{i}',log,b)
stdin=''.join(f'{log} {b.hex() or "-"}\n' for _,log,b in cases)
ref=run([str(W/'reference')],input=stdin).splitlines()
rust=run([str(W/'decoder')],input=stdin).splitlines()
assert len(ref)==len(rust)==len(cases)
assert ref==rust, [(cases[i][0],a,b) for i,(a,b) in enumerate(zip(ref,rust)) if a!=b][:5]
# Baseline includes the real existing Rust source, unchanged, to demonstrate rejection.
base=ROOT/'src/node115-db/src/rocks_db/wal_records.rs'
(W/'baseline.rs').write_text('#[path='+json.dumps(str(base))+'] mod baseline;\nfn main(){let bytes: &[u8]=&'+repr(list(frame(5,1,b'checkpoint')))+'; assert_eq!(baseline::ordinary_wal_records(bytes), Err(baseline::WalError::UnsupportedRecordType(5))); println!("UnsupportedRecordType(5)");}\n', encoding="utf-8")
run(['rustc','--edition=2024',str(W/'baseline.rs'),'-o',str(W/'baseline')],stderr=subprocess.STDOUT)
baseline=run([str(W/'baseline')]).strip()
mutations={
    'wrong-header-size': ('        11\n', '        7\n'),
    'truncate-expected-log': ('u64::from(log) != expected_log', 'log != expected_log as u32'),
    'omit-log-from-crc': ('crc32c(&b[6..header+len])', 'crc32c(&b[6..7].iter().chain(b[header..header+len].iter()).copied().collect::<Vec<_>>())'),
}
mutant_results={}
original=(P/'decoder.rs').read_text(encoding="utf-8")
for name,(before,after) in mutations.items():
    assert before in original
    path=W/(name+'.rs'); path.write_text(original.replace(before,after), encoding="utf-8")
    run(['rustc','--edition=2024','-C','opt-level=2',str(path),'-o',str(W/name)],stderr=subprocess.STDOUT)
    out=run([str(W/name)],input=stdin).splitlines()
    mismatches=sum(a!=b for a,b in zip(ref,out))
    assert len(out)==len(ref) and mismatches>0
    mutant_results[name]=mismatches
case_rows='name\tcode\tconsumed\n'+''.join(f'{case[0]}\t{result.split()[0]}\t{result.split()[1]}\n' for case,result in zip(cases,ref))
(W/'case-results.tsv').write_text(case_rows, encoding="utf-8")
if (P/'case-results.tsv').exists(): assert (P/'case-results.tsv').read_text(encoding="utf-8")==case_rows
report={'target_sha256':sha(binary),'cases':len(cases),'matched':len(cases),'baseline':baseline,
        'ranges':ranges,'linked_dependency_windows':linked,'reference_prefix_sha256':sha(prefix.encode()),
        'source_sha256':{str(p.relative_to(ROOT) if p.is_absolute() else p):sha(p.read_bytes()) for p in [base,V/'db/log_reader.cc',V/'db/log_format.h',P/'decoder.rs',P/'reference.cc']},
        'tools':{'rustc':run(['rustc','--version']).strip(),'g++':run(['g++','--version']).splitlines()[0],'python':sys.version.split()[0],'capstone':capstone.__version__},
        'normalization_masks':[], 'mutant_mismatches':mutant_results,
        'input_stream_sha256':sha(stdin.encode()),'reference_output_sha256':sha(('\n'.join(ref)+'\n').encode()),'rust_output_sha256':sha(('\n'.join(rust)+'\n').encode()),'case_results_sha256':sha(case_rows.encode())}
(W/'measurements.json').write_text(json.dumps(report,indent=2)+'\n', encoding="utf-8")
(W/'instructions.tsv').write_text(evidence, encoding="utf-8")
(W/'comparison.txt').write_text(f'cases={len(cases)} matches={len(cases)} mismatches=0\nbaseline={baseline}\nreference_prefix_sha256={sha(prefix.encode())}\n', encoding="utf-8")
if (P/'measurements.json').exists():
    saved=json.loads((P/'measurements.json').read_text(encoding="utf-8"))
    for key in ['target_sha256','cases','matched','baseline','ranges','linked_dependency_windows','reference_prefix_sha256','source_sha256','mutant_mismatches','input_stream_sha256','reference_output_sha256','rust_output_sha256','case_results_sha256']: assert report[key]==saved[key],key
print((W/'comparison.txt').read_text(encoding="utf-8"),end='')
print('mutant mismatches:',json.dumps(mutant_results,sort_keys=True))
