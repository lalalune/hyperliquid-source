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

EXPECTED_CHECKS_EXACT = ['Repository validation on base 9b586d10f9; packet-only additions.', '', '$ CARGO_TARGET_DIR=$PWD/work/vaults-lower-rmp/tests cargo +1.95.0 test --offline --locked --manifest-path research/work-items/RE-001-i3925-lower-subaccount-address-ser/harness/Cargo.toml', '   Compiling proc-macro2 v1.0.107 (<checkout>/src/node-runtime/vendor/proc-macro2-1.0.107)', '   Compiling unicode-ident v1.0.27 (<checkout>/src/node-runtime/vendor/unicode-ident-1.0.27)', '   Compiling quote v1.0.47 (<checkout>/src/node-runtime/vendor/quote-1.0.47)', '   Compiling autocfg v1.5.1 (<checkout>/src/node-runtime/vendor/autocfg-1.5.1)', '   Compiling serde_core v1.0.229 (<checkout>/src/node-runtime/vendor/serde_core-1.0.229)', '   Compiling serde v1.0.229 (<checkout>/src/node-runtime/vendor/serde-1.0.229)', '   Compiling byteorder v1.5.0 (<checkout>/src/node-runtime/vendor/byteorder-1.5.0)', '   Compiling num-traits v0.2.19 (<checkout>/src/node-runtime/vendor/num-traits-0.2.19)', '   Compiling syn v3.0.10 (<checkout>/src/node-runtime/vendor/syn-3.0.10)', '   Compiling rmp v0.8.15 (<checkout>/src/node-runtime/vendor/rmp-0.8.15)', '   Compiling serde_derive v1.0.229 (<checkout>/src/node-runtime/vendor/serde_derive-1.0.229)', '   Compiling rmp-serde v1.3.0 (<checkout>/src/node-runtime/vendor/rmp-serde-1.3.0)', '   Compiling vaults_lower_rmp v0.1.0 (<checkout>/research/work-items/RE-001-i3925-lower-subaccount-address-ser/harness)', '    Finished `test` profile [unoptimized + debuginfo] target(s) in 5.22s', '     Running unittests src/main.rs (work/vaults-lower-rmp/tests/debug/deps/vaults_lower_rmp-30a5916e93a38554)', '', 'running 1 test', 'test tests::subaccount_keys_and_addresses ... ok', '', 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', '', '$ make verify', 'python3 tools/artifacts.py verify', 'SHA-256 OK: artifacts/keys/pub_key.asc', 'SHA-256 OK: artifacts/node/115/hl-node', 'SHA-256 OK: artifacts/node/115/hl-node.asc', 'SHA-256 OK: artifacts/node/115/node_metadata.json', 'SHA-256 OK: artifacts/visor/captured/hl-visor', 'SHA-256 OK: artifacts/visor/captured/hl-visor.asc', 'Valid signature: artifacts/node/115/hl-node', 'Valid signature: artifacts/visor/captured/hl-visor', 'Pinned upstream binary, signature and public key match.', 'python3 tools/verify_imports.py', 'Verified 39 imported files and all pinned source repositories.', 'python3 tools/verify_packets.py', 'verify_packets: Packet file digest mismatch: repository-test.log.gz', 'make: *** [Makefile:14: verify] Error 1', '', '$ make fde-index', 'python3 tools/fde_extents.py --release 115', '{', '  "binary_sha256": "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301",', '  "cie_records": 3,', '  "cie_augmentations": {', '    "zPLR": 2,', '    "zR": 1', '  },', '  "fde_records": 135313,', '  "unwind_table_entries": 135313,', '  "fde_records_not_in_unwind_table": 0,', '  "unwind_start_differs_from_fde_start": 0,', '  "unique_fde_starts": 135313,', '  "duplicate_start": 0,', '  "zero_length": 0,', '  "starts_inside_earlier_extent": 0,', '  "extent_crosses_section_end": 0,', '  "end_equals_next_index_upper_bound": 8538,', '  "end_exceeds_next_index_upper_bound": 0,', '  "with_lsda": 52682,', '  "lsda_outside_gcc_except_table": 0,', '  "same_section_gaps": {', '    "int3_only_gaps": 126642,', '    "int3_only_bytes": 992570,', '    "other_bytes_gaps": 133,', '    "other_bytes_bytes": 65949', '  },', '  "executable_sections": {', '    ".text": {', '      "section_bytes": 83719936,', '      "fde_covered_bytes": 82661417,', '      "bytes_before_first_fde": 0,', '      "bytes_after_last_fde": 0', '    },', '    ".init": {', '      "section_bytes": 27,', '      "fde_covered_bytes": 0,', '      "bytes_before_first_fde": 27,', '      "bytes_after_last_fde": 0', '    },', '    ".fini": {', '      "section_bytes": 13,', '      "fde_covered_bytes": 0,', '      "bytes_before_first_fde": 13,', '      "bytes_after_last_fde": 0', '    },', '    ".plt": {', '      "section_bytes": 4464,', '      "fde_covered_bytes": 0,', '      "bytes_before_first_fde": 4464,', '      "bytes_after_last_fde": 0', '    }', '  },', '  "limitations": "An FDE extent is the unwind-described address range, not a validated function boundary. Split hot/cold parts get separate FDEs and code without unwind data has none. Gap classes are byte patterns only: other-byte gaps may hold NOP fill, data or code without FDEs. No component ownership or equivalence is established."', '}', '', '$ make reproduce', 'python3 tools/reproduce.py', 'SHA-256 OK: artifacts/keys/pub_key.asc', 'SHA-256 OK: artifacts/node/115/hl-node', 'SHA-256 OK: artifacts/node/115/hl-node.asc', 'SHA-256 OK: artifacts/node/115/node_metadata.json', 'SHA-256 OK: artifacts/visor/captured/hl-visor', 'SHA-256 OK: artifacts/visor/captured/hl-visor.asc', 'Valid signature: artifacts/node/115/hl-node', 'Valid signature: artifacts/visor/captured/hl-visor', 'Pinned upstream binary, signature and public key match.', 'Reproduced hl-node-115 inventory.', 'Reproduced hl-visor inventory.', '', 'make test: stopped after observed ABCI failures; full suite NOT passed. The initial missing FDE TSV was subsequently generated with make fde-index. The ABCI placed.bin mismatch remains outside this packet. Full partial log in repository-test.partial.log.gz.']

def checks_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_CHECKS_EXACT else 'checks.log'

EXPECTED_HELPER_EXACT = ['', 'artifacts/node/115/hl-node:     file format elf64-x86-64', '', '', 'Disassembly of section .text:', '', '0000000002277b70 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3ad08c0>:', ' 2277b70:\t41 57                \tpush   %r15', ' 2277b72:\t41 56                \tpush   %r14', ' 2277b74:\t53                   \tpush   %rbx', ' 2277b75:\t48 83 ec 30          \tsub    $0x30,%rsp', ' 2277b79:\t49 89 f6             \tmov    %rsi,%r14', ' 2277b7c:\t48 89 fb             \tmov    %rdi,%rbx', ' 2277b7f:\t49 bf 00 00 00 00 00 \tmovabs $0x8000000000000000,%r15', ' 2277b86:\t00 00 80 ', ' 2277b89:\t48 83 f9 0a          \tcmp    $0xa,%rcx', ' 2277b8d:\t75 1d                \tjne    2277bac <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3ad0884>', ' 2277b8f:\t48 b8 5f 45 78 74 53 \tmovabs $0x757274537478455f,%rax', ' 2277b96:\t74 72 75 ', ' 2277b99:\t48 33 02             \txor    (%rdx),%rax', ' 2277b9c:\t0f b7 4a 08          \tmovzwl 0x8(%rdx),%ecx', ' 2277ba0:\t48 81 f1 63 74 00 00 \txor    $0x7463,%rcx', ' 2277ba7:\t48 09 c1             \tor     %rax,%rcx', ' 2277baa:\t74 59                \tje     2277c05 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3ad082b>', ' 2277bac:\t0f 57 c0             \txorps  %xmm0,%xmm0', ' 2277baf:\t0f 11 44 24 1a       \tmovups %xmm0,0x1a(%rsp)', ' 2277bb4:\t0f 29 44 24 10       \tmovaps %xmm0,0x10(%rsp)', ' 2277bb9:\t0f 29 04 24          \tmovaps %xmm0,(%rsp)', ' 2277bbd:\t48 89 e7             \tmov    %rsp,%rdi', ' 2277bc0:\tbe 2a 00 00 00       \tmov    $0x2a,%esi', ' 2277bc5:\tb9 14 00 00 00       \tmov    $0x14,%ecx', ' 2277bca:\t4c 89 c2             \tmov    %r8,%rdx', ' 2277bcd:\t45 31 c0             \txor    %r8d,%r8d', ' 2277bd0:\tff 15 32 d1 26 04    \tcall   *0x426d132(%rip)        # 64e4d08 <__register_atfork@plt+0xf3178>', ' 2277bd6:\t4c 89 f7             \tmov    %r14,%rdi', ' 2277bd9:\t48 89 c6             \tmov    %rax,%rsi', ' 2277bdc:\te8 6f 0b 37 00       \tcall   25e8750 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x375fce0>', ' 2277be1:\t48 83 f8 02          \tcmp    $0x2,%rax', ' 2277be5:\t75 06                \tjne    2277bed <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3ad0843>', ' 2277be7:\t49 83 c7 04          \tadd    $0x4,%r15', ' 2277beb:\teb 08                \tjmp    2277bf5 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3ad083b>', ' 2277bed:\t48 89 43 08          \tmov    %rax,0x8(%rbx)', ' 2277bf1:\t48 89 53 10          \tmov    %rdx,0x10(%rbx)', ' 2277bf5:\t4c 89 3b             \tmov    %r15,(%rbx)', ' 2277bf8:\t48 89 d8             \tmov    %rbx,%rax', ' 2277bfb:\t48 83 c4 30          \tadd    $0x30,%rsp', ' 2277bff:\t5b                   \tpop    %rbx', ' 2277c00:\t41 5e                \tpop    %r14', ' 2277c02:\t41 5f                \tpop    %r15', ' 2277c04:\tc3                   \tret', ' 2277c05:\t0f 57 c0             \txorps  %xmm0,%xmm0', ' 2277c08:\t0f 11 44 24 1a       \tmovups %xmm0,0x1a(%rsp)', ' 2277c0d:\t0f 29 44 24 10       \tmovaps %xmm0,0x10(%rsp)', ' 2277c12:\t0f 29 04 24          \tmovaps %xmm0,(%rsp)', ' 2277c16:\t48 89 e7             \tmov    %rsp,%rdi', ' 2277c19:\tbe 2a 00 00 00       \tmov    $0x2a,%esi', ' 2277c1e:\tb9 14 00 00 00       \tmov    $0x14,%ecx', ' 2277c23:\t4c 89 c2             \tmov    %r8,%rdx', ' 2277c26:\t45 31 c0             \txor    %r8d,%r8d', ' 2277c29:\tff 15 d9 d0 26 04    \tcall   *0x426d0d9(%rip)        # 64e4d08 <__register_atfork@plt+0xf3178>', ' 2277c2f:\t49 83 c7 02          \tadd    $0x2,%r15', ' 2277c33:\t4c 89 3b             \tmov    %r15,(%rbx)', ' 2277c36:\t48 8d 05 ff bf 37 fe \tlea    -0x1c84001(%rip),%rax        # 5f3c3c <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x57547f4>', ' 2277c3d:\t48 89 43 08          \tmov    %rax,0x8(%rbx)', ' 2277c41:\t48 c7 43 10 0e 00 00 \tmovq   $0xe,0x10(%rbx)', ' 2277c48:\t00 ', ' 2277c49:\teb ad                \tjmp    2277bf8 <_ZNKSt5ctypeIcE8do_widenEc@@Base-0x3ad0838>']

def helper_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_HELPER_EXACT else 'helper.asm'


def static():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if checks_exact_mismatch(open(_exact_dir / 'checks.log').read().splitlines()):
        raise AssertionError('checks.log exact mismatch')
    if helper_exact_mismatch(open(_exact_dir / 'helper.asm').read().splitlines()):
        raise AssertionError('helper.asm exact mismatch')
    image=x.load_image(expected=SHA)
    body=V['va_bytes'](image.blob,START,END-START)
    ins=facts(image,body)
    print('target',SHA,hex(START),hex(END),'body sha256',hashlib.sha256(body).hexdigest(),len(ins),'instructions')
    print('calls',json.dumps({hex(k):hex(v) for k,v in CALLS.items()},sort_keys=True))
    print('keys',[(hex(k),hex(v[0]),v[1].decode()) for k,v in KEYS.items()])
    require(image.exact_fde(0x2248b10)==(0x2248b10,0x2249947),'caller extent')
    md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    caller=list(md.disasm(V['va_bytes'](image.blob,0x2248b10,0xe37),0x2248b10))
    sites=[i.address for i in caller if i.mnemonic=='call' and i.op_str==hex(START)]
    require(sites==[0x22490ff,0x224940e,0x22494a8],'caller sites')
    print('caller sites',list(map(hex,sites)))
    require(image.exact_fde(0x2277b70)==(0x2277b70,0x2277c4b),'newtype helper extent')
    # The helper tests the special rmp-serde extension name before the ordinary hex path.
    raw=V['va_bytes'](image.blob,0x2277b70,219)
    require(raw[25:29]==bytes.fromhex('4883f90a'),'special name length')
    require(b'_ExtStru' in raw and bytes.fromhex('4881f163740000') in raw,'extension name')
    print('helper',hex(0x2277b70),'219 B; _ExtStruct test; ordinary path calls write_str')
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
    print('negative controls rejected',controls)
    overlaps=[r['id'] for r in registry.load()['windows'] if r['target']=='node115' and r['start']<END and r['end']>START]
    print('current overlaps (no registration performed)',overlaps)

def build():
    with tempfile.TemporaryDirectory() as tmp:
        env=dict(os.environ,CARGO_TARGET_DIR=tmp,RUSTFLAGS='-C save-temps')
        cmd=['cargo','+1.95.0','build','--release','--offline','--locked','--manifest-path',str(HERE/'harness/Cargo.toml')]
        print('fresh target: cargo +1.95.0 build --release --offline --locked; RUSTFLAGS=-C save-temps',flush=True)
        p=subprocess.run(cmd,env=env,capture_output=True,text=True)
        if p.returncode:print(p.stderr);p.check_returncode()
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
        print('candidate complete function lengths', [r['length'] for r in rows])
        # A negative result: these candidates cannot be registered as the complete 395-byte FDE.
        require(all(r['length']!=END-START for r in rows),'candidate changed; inspect it')
        return rows

if __name__=='__main__':
    static()
    a,b=build(),build()
    require(a==b,'two clean builds differ')
    print('two clean builds equal; extent mismatch retained, zero identity credit')
    path=HERE/'candidates.json'
    if '--record' in sys.argv:path.write_text(json.dumps(a,indent=2)+'\n')
    else:require(
        canonical_candidates(json.loads(path.read_text())) == canonical_candidates(a),
        'candidate snapshot changed')
