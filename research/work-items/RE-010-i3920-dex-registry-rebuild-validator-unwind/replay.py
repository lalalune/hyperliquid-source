#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Static exception-edge validation and host Rust cleanup tests; never run target."""
import hashlib, io, json, os, shutil, subprocess, sys
from pathlib import Path
import capstone
from elftools.elf.elffile import ELFFile
P = Path(__file__).resolve().parent
ROOT = P.parents[2]
WORK = ROOT / 'work/worker38-unwind'
sys.path.insert(0, str(ROOT / 'tools'))
from fde_extents import fde_extents
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
def sha(b): return hashlib.sha256(b).hexdigest()
def require(ok):
    if not ok: raise ValueError('static contract rejected')
def decode_lsda(b, base):
    pos = 0
    def byte():
        nonlocal pos
        require(pos < len(b)); x = b[pos]; pos += 1; return x
    def uleb():
        value = 0
        for shift in range(0, 70, 7):
            x = byte(); value |= (x & 127) << shift
            if x < 128: return value
        raise ValueError('oversized uleb')
    require(byte() == 255)
    type_encoding = byte()
    require(type_encoding in (255, 155))
    type_offset = uleb() if type_encoding != 255 else None
    require(byte() == 1)
    size = uleb(); stop = pos + size
    require(stop <= len(b)); rows = []
    while pos < stop:
        start, length, lp, action = uleb(), uleb(), uleb(), uleb()
        require(pos <= stop)
        rows.append([base + start, base + start + length, base + lp if lp else 0, action])
    require(pos == stop)
    return rows, stop, [type_encoding, type_offset]

def run(args, success=True):
    r = subprocess.run(args, cwd=ROOT, env=dict(os.environ, CARGO_BUILD_JOBS='2', CARGO_NET_OFFLINE='true'), text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    require((r.returncode == 0) == success)
    return r.stdout

def main():
    WORK.mkdir(parents=True, exist_ok=True)
    data = (ROOT / 'artifacts/node/115/hl-node').read_bytes(); require(sha(data) == SHA)
    elf = ELFFile(io.BytesIO(data))
    def read(a, n):
        s = next(s for s in elf.iter_sections() if s['sh_type'] != 'SHT_NOBITS' and s['sh_addr'] <= a and a+n <= s['sh_addr']+s['sh_size'])
        off = s['sh_offset'] + a-s['sh_addr']; return data[off:off+n], off
    _, fdes, _ = fde_extents(data)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64); md.detail = True
    records = {'target_sha256': SHA, 'fdes': [], 'windows': [], 'bindings': []}
    all_rows = {}
    for a, z, lsda in [(0x22b3160,0x22b3298,0x208f88),(0x2913750,0x2914169,0x242b44)]:
        f = next(f for f in fdes if f['start'] == a)
        require(f['end'] == z and f['lsda'] == lsda)
        b, off = read(a,z-a)
        insns = list(md.disasm(b,a)); require(sum(i.size for i in insns) == len(b))
        boundaries = {i.address for i in insns} | {z}
        raw, lsdaoff = read(lsda,128); rows, size, metadata = decode_lsda(raw,a)
        for start,end,lp,action in rows:
            require(start in boundaries and end in boundaries and start <= end)
            require(lp == 0 or lp in boundaries)
        all_rows[a] = rows
        records['fdes'].append(dict(start=hex(a),end=hex(z),body_sha256=sha(b),file_offset=hex(off),fde=hex(f['fde']),cie=hex(f['cie']),lsda=hex(lsda),lsda_file_offset=hex(lsdaoff),lsda_bytes=raw[:size].hex(),rows=[[hex(x) for x in r] for r in rows]))
        # Every retained LSDA byte has a semantic decoding effect or is rejected.
        for pos in range(size):
            mutant = bytearray(raw[:size]); mutant[pos] ^= 1
            try: changed, stop, changed_metadata = decode_lsda(mutant,a)
            except (ValueError, IndexError): continue
            require(changed != rows or stop != size or changed_metadata != metadata)
        for cut in range(size):
            try: decode_lsda(raw[:cut],a)
            except (ValueError, IndexError): continue
            raise AssertionError('truncated LSDA accepted')
    require(all_rows[0x22b3160] == [[0x22b3160,0x22b3247,0,0],[0x22b3247,0x22b3263,0x22b3276,0],[0x22b3263,0x22b3298,0,0]])
    def route(base, call):
        rows = [r for r in all_rows[base] if r[0] <= call < r[1]]
        require(len(rows) == 1); return rows[0][2:]
    expected = [(0x22b3160,0x22b324e,0x22b3276),(0x22b3160,0x22b325d,0x22b3276),
                (0x22b3160,0x22b31bf,0),(0x22b3160,0x22b3270,0),
                (0x2913750,0x2913af0,0x2914095),(0x2913750,0x2913ee4,0x2914095),
                (0x2913750,0x2913f35,0x2914124)]
    for base,call,lp in expected: require(route(base,call) == [lp,0])
    records['routes'] = [[hex(x) for x in row] for row in expected]
    ranges = [(0x22b3276,0x22b3298),(0x2913ad2,0x2913af6),(0x2913ea4,0x2913f3c),
              (0x2913fe9,0x2914021),(0x2914095,0x29140a1),(0x2914124,0x2914169)]
    selected = {}
    for a,z in ranges:
        b, off = read(a,z-a); insns = list(md.disasm(b,a)); require(sum(i.size for i in insns)==len(b))
        selected.update({i.address:i for i in insns})
        records['windows'].append(dict(start=hex(a),end=hex(z),file_offset=hex(off),bytes=b.hex(),sha256=sha(b),instructions=[f'{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}' for i in insns]))
    anchors = {0x22b3279:'test rbx, rbx',0x22b327e:'shl rbx, 3',0x22b3282:'mov rdi, r14',0x22b3285:'mov rsi, rbx',0x22b3288:'xor edx, edx',
       0x2913ad6:'mov r15, qword ptr [rsi + 8]',0x2913ada:'mov r12, qword ptr [rsi + 0x10]',
       0x2913ead:'mov byte ptr [rax + 0x468], 2',0x2913ef5:'mov qword ptr [rsp + 8], rax',
       0x2914095:'mov qword ptr [rsp], r15',0x2914127:'cmp qword ptr [rsp + 8], 0',
       0x2914134:'shl rsi, 3',0x2914138:'mov rdi, rbp',0x291413b:'xor edx, edx',
       0x2914152:'mov rdi, r12',0x2914155:'mov rsi, qword ptr [rsp]',0x2914159:'xor edx, edx'}
    for a,text in anchors.items(): require(f'{selected[a].mnemonic} {selected[a].op_str}' == text)
    rel = {r['r_offset']:r['r_addend'] for r in elf.get_section_by_name('.rela.dyn').iter_relocations() if r['r_info_type']==8}
    for a in [0x22b328a,0x291413d,0x291415b]:
        i=selected[a]; require(i.mnemonic=='call'); slot=a+i.size+i.operands[0].mem.disp
        require(slot==0x64df4a0 and rel[slot]==0x635de30)
        records['bindings'].append(dict(call=hex(a),slot=hex(slot),destination=hex(rel[slot])))
    # Resolve the external unwind symbol by actual PLT/JUMP_SLOT records.
    stub,_=read(0x63f0a50,6); require(stub[:2]==b'\xff\x25')
    slot=0x63f0a56+int.from_bytes(stub[2:],'little',signed=True)
    r=next(r for r in elf.get_section_by_name('.rela.plt').iter_relocations() if r['r_offset']==slot)
    symbol=elf.get_section_by_name('.dynsym').get_symbol(r['r_info_sym']).name
    require(r['r_info_type']==7 and symbol=='_Unwind_Resume')
    records['unwind_plt']=dict(va='0x63f0a50',bytes=stub.hex(),slot=hex(slot),symbol=symbol)
    for a in [0x22b3293,0x291414d,0x2914164]:
        i=selected[a]; require(i.mnemonic=='call' and i.operands[0].imm==0x63f0a50)
    path=P/'observations.json'
    if '--record' in sys.argv: path.write_text(json.dumps(records,indent=2)+'\n', encoding="utf-8")
    else: require(json.loads(path.read_text(encoding="utf-8"))==records)
    print('PASS: two FDEs; 18 LSDA rows; seven selected exception routes; three release bindings; _Unwind_Resume PLT')
    print('PASS: LSDA byte corruption and every truncated-prefix control')
    test='src/dex-registry/tests/validator_unwind_115.rs'
    print('test source SHA256',sha((ROOT/test).read_bytes()))
    for release in [False,True]:
        args=['cargo','test','--offline','--locked','--manifest-path','src/dex-registry/Cargo.toml','--target-dir',str(WORK/'target'),'--test','validator_unwind_115']
        if release: args+=['--release']
        log=run(args+['--','--test-threads=1']); require('6 passed; 0 failed' in log)
        print('PASS: Rust', 'release' if release else 'debug', '6 tests')
    # Copy only the owned crate. All dependencies remain the real local paths.
    scratch=WORK/'mutant'; shutil.copytree(ROOT/'src/dex-registry',scratch,dirs_exist_ok=True,ignore=shutil.ignore_patterns('target'))
    manifest=(scratch/'Cargo.toml').read_text(encoding="utf-8")
    manifest=manifest.replace('path = "../','path = "'+str(ROOT/'src')+'/')
    (scratch/'Cargo.toml').write_text(manifest, encoding="utf-8")
    source=(ROOT/'src/dex-registry/src/registry.rs').read_text(encoding="utf-8")
    needle='            for asset in assets {\n                halt(self, asset);'
    require(source.count(needle)==1)
    mutant=source.replace(needle,'            let assets = std::mem::ManuallyDrop::new(assets);\n            for asset in assets.iter().copied() {\n                halt(self, asset);')
    (scratch/'src/registry.rs').write_text(mutant, encoding="utf-8")
    log=run(['cargo','test','--offline','--locked','--manifest-path',str(scratch/'Cargo.toml'),'--target-dir',str(WORK/'mutant-target'),'--test','validator_unwind_115','halt_unwind_releases_full_capacity','--','--test-threads=1'],success=False)
    require('test result: FAILED' in log and 'left: (1, 0)' in log)
    print('PASS: leaked-buffer production-code mutant rejected by allocation observer')
    print(run(['rustc','--version']).strip())
if __name__ == '__main__': main()
