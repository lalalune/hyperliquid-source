"""#3925: lower SubAccount serializer Address boundary; no identity credit. MIT."""
import hashlib
import json
import os
import re
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import tempfile
import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import x86_115 as x
import vaults_registry_i3925 as registry
V = runpy.run_path(str(HERE.parent / 'RE-001-i3925-vaults-vault-rmp-serialize/verify.py'))
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, END = 0x274c270, 0x274c3fb
CALLS = {0x274c2a2:0x25e7670, 0x274c2d1:0x25e7940,
         0x274c2fe:0x25e8750, 0x274c316:0x25e8750, 0x274c33b:0x25e8750,
         0x274c35c:0x2277b70, 0x274c381:0x25e8750, 0x274c3a5:0x2277b70}
KEYS = {0x274c2ef:(0x5f66ce,b'n'), 0x274c32c:(0x5f687a,b's'),
        0x274c372:(0x5f6d13,b'm'), 0x274c34a:(0x5ed201,b'Address'),
        0x274c390:(0x5ed201,b'Address')}

def require(ok, label):
    if not ok: raise ValueError(label)

_SYMBOL_HASH = re.compile(r'17h[0-9a-f]{16}E$')

def canonical_candidates(rows):
    canonical = []
    for row in rows:
        item = dict(row)
        item['symbol'] = _SYMBOL_HASH.sub('', item['symbol'])
        item['relocations'] = [
            dict(r, symbol=_SYMBOL_HASH.sub('', r['symbol']))
            for r in row['relocations']
        ]
        canonical.append(json.dumps(item, sort_keys=True, separators=(',', ':')))
    return sorted(canonical)

def facts(image, body, end=END):
    require(image.exact_fde(START)==(START,end), 'extent')
    md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    ins=list(md.disasm(body,START))
    require(sum(i.size for i in ins)==END-START,'complete decode')
    calls={i.address:int(i.op_str,16) for i in ins if i.mnemonic=='call'}
    require(calls==CALLS,'calls')
    for site,(address,literal) in KEYS.items():
        off=site-START
        require(body[off:off+2]==b'\x48\x8d','lea')
        require(site+7+struct.unpack_from('<i',body,off+3)[0]==address,'literal destination')
        require(V['va_bytes'](image.blob,address,len(literal))==literal,'literal bytes')
    for dest in set(CALLS.values()):image.exact_fde(dest)
    return ins

def static():
    image=x.load_image(expected=SHA)
    body=V['va_bytes'](image.blob,START,END-START)
    ins=facts(image,body)
    print('target',SHA,hex(START),hex(END),'body sha256',hashlib.sha256(body).hexdigest(),len(ins),'instructions', flush=True)
    print('calls',json.dumps({hex(k):hex(v) for k,v in CALLS.items()},sort_keys=True), flush=True)
    print('keys',[(hex(k),hex(v[0]),v[1].decode()) for k,v in KEYS.items()], flush=True)
    require(image.exact_fde(0x2248b10)==(0x2248b10,0x2249947),'caller extent')
    md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    caller=list(md.disasm(V['va_bytes'](image.blob,0x2248b10,0xe37),0x2248b10))
    sites=[i.address for i in caller if i.mnemonic=='call' and i.op_str==hex(START)]
    require(sites==[0x22490ff,0x224940e,0x22494a8],'caller sites')
    print('caller sites',list(map(hex,sites)), flush=True)
    require(image.exact_fde(0x2277b70)==(0x2277b70,0x2277c4b),'newtype helper extent')
    # The helper tests the special rmp-serde extension name before the ordinary hex path.
    raw=V['va_bytes'](image.blob,0x2277b70,219)
    require(raw[25:29]==bytes.fromhex('4883f90a'),'special name length')
    require(b'_ExtStru' in raw and bytes.fromhex('4881f163740000') in raw,'extension name')
    print('helper',hex(0x2277b70),'219 B; _ExtStruct test; ordinary path calls write_str', flush=True)
    controls=0
    for site in CALLS:
        bad=bytearray(body);bad[site-START+1]^=1
        try:facts(image,bad)
        except ValueError:controls+=1
        else:raise ValueError('call mutation accepted')
    for site in KEYS:
        bad=bytearray(body);bad[site-START+3]^=1
        try:facts(image,bad)
        except ValueError:controls+=1
        else:raise ValueError('literal mutation accepted')
    for end in (END-1,END+1):
        try:facts(image,body,end)
        except ValueError:controls+=1
        else:raise ValueError('extent mutation accepted')
    print('negative controls rejected',controls, flush=True)
    overlaps=[r['id'] for r in registry.load()['windows'] if r['target']=='node115' and r['start']<END and r['end']>START]
    print('current overlaps (no registration performed)',overlaps, flush=True)

def build():
    with tempfile.TemporaryDirectory() as tmp:
        env=dict(os.environ,CARGO_TARGET_DIR=tmp,RUSTFLAGS='-C save-temps')
        cmd=['cargo','+1.95.0','build','--release','--offline','--locked','--manifest-path',str(HERE/'harness/Cargo.toml')]
        print('fresh target: cargo +1.95.0 build --release --offline --locked; RUSTFLAGS=-C save-temps',flush=True)
        p=subprocess.run(cmd,env=env,capture_output=True,text=True)
        if p.returncode:print(p.stderr, flush=True);p.check_returncode()
        rows=[]
        for f in sorted(Path(tmp,'release/deps').glob('vaults_lower_rmp-*.rcgu.o')):
            # Skip runtime startup objects, which may contain unsupported TLS relocation kinds.
            if '.vaults_lower_rmp.' not in f.name:continue
            for s,b,r in V['object_relocated_functions'](f.read_bytes()):
                if 'SubAccount' in s and '9serialize' in s:
                    rows.append({'symbol':s,'length':len(b),'sha256':hashlib.sha256(b).hexdigest(),
                                 'relocations':r})
        require(rows,'no candidate')
        rows.sort(key=lambda r:r['symbol'])
        print('candidate complete function lengths', [r['length'] for r in rows], flush=True)
        # A negative result: these candidates cannot be registered as the complete 395-byte FDE.
        require(all(r['length']!=END-START for r in rows),'candidate changed; inspect it')
        return rows

if __name__=='__main__':
    static()
    a,b=build(),build()
    require(a==b,'two clean builds differ')
    print('two clean builds equal; extent mismatch retained, zero identity credit', flush=True)
    path=HERE/'candidates.json'
    if '--record' in sys.argv:path.write_text(json.dumps(a,indent=2)+'\n')
    else:require(
        canonical_candidates(json.loads(path.read_text())) == canonical_candidates(a),
        'candidate snapshot changed')
