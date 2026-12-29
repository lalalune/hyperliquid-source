#!/usr/bin/env python3
"""Static #115 collector comparison; executes only locally compiled Rust tests."""
import hashlib, io, json, re, struct, subprocess, tempfile
from pathlib import Path
from elftools.elf.elffile import ELFFile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PIN = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, END = 0x2506ac0, 0x2506b50
BINDINGS = {'next_key':0x2387b20, '_Unwind_Resume':0x63f0a50}
def require(ok, why):
    if not ok: raise ValueError(why)
def sha(data): return hashlib.sha256(data).hexdigest()
def run(args): return subprocess.check_output(args, stderr=subprocess.STDOUT, text=True)
def read(elf, address, size):
    for s in elf.iter_sections():
        if s['sh_addr'] <= address and address+size <= s['sh_addr']+s['sh_size'] and s['sh_type'] != 'SHT_NOBITS':
            return s.data()[address-s['sh_addr']:address-s['sh_addr']+size]
    raise ValueError('unmapped address')
def relocate(raw, rels, bindings):
    result = bytearray(raw)
    for offset, name, addend, kind in rels:
        require(kind == 4 and name in bindings and addend == -4, 'unexpected relocation')
        struct.pack_into('<i', result, offset, bindings[name]+addend-(START+offset))
    return bytes(result)
def same(a,b):
    require(a == b, 'complete body mismatch')
def main():
    for line in (HERE/'MANIFEST.sha256').read_text(encoding="utf-8").splitlines():
        digest, filename = line.split('  ',1)
        require(sha((HERE/filename).read_bytes()) == digest, 'manifest '+filename)
    target_path = ROOT/'artifacts/node/115/hl-node'
    data = target_path.read_bytes()
    require(sha(data) == PIN, 'target digest')
    elf = ELFFile(io.BytesIO(data))
    native = read(elf, START, END-START)
    observed = json.loads((HERE/'observations.json').read_text(encoding="utf-8"))
    require(native.hex() == observed['body_hex'], 'pinned target body')
    # Stream real unwind records; an index start alone is insufficient.
    found = {}
    p = subprocess.Popen(['readelf','--debug-dump=frames',str(target_path)],stdout=subprocess.PIPE, text=True)
    for line in p.stdout:
        m = re.search(r'^([0-9a-f]+).* FDE .*pc=([0-9a-f]+)\.\.([0-9a-f]+)',line)
        if m and int(m[2],16) in (START, 0x22bad90, 0x2387b20):
            found[hex(int(m[2],16))] = {'offset':int(m[1],16),'end':int(m[3],16)}
    require(p.wait() == 0, 'readelf failure')
    require(found == observed['fdes'], 'FDE extent/offset')
    require(found[hex(START)]['end'] == END, 'collector extent')
    focused = json.loads((HERE/'focused-records.json').read_text(encoding="utf-8"))
    helper = focused['helper_records'][0]
    require(helper['start'] == BINDINGS['next_key'] and helper['end'] == found[hex(helper['start'])]['end'], 'helper record extent')
    require(sha(read(elf,helper['start'],helper['end']-helper['start'])) == helper['target_body_sha256'], 'helper record digest')
    require(focused['seed_catalogue']['binary_sha256'] == PIN, 'seed target')
    require(read(elf,0x22bae2d,5) == bytes.fromhex('e88ebc2400'), 'producer call xref')
    require(0x22bae32+struct.unpack('<i',read(elf,0x22bae2e,4))[0] == START,'xref destination')
    # Independently resolve the unwind PLT instruction to its named import.
    plt = read(elf,BINDINGS['_Unwind_Resume'],6)
    require(plt[:2] == b'\xff\x25','unwind PLT opcode')
    slot = BINDINGS['_Unwind_Resume']+6+struct.unpack('<i',plt[2:])[0]
    imports = []
    for s in elf.iter_sections():
        if s['sh_type'] == 'SHT_RELA':
            syms = elf.get_section(s['sh_link'])
            for r in s.iter_relocations():
                if r['r_offset'] == slot:
                    imports.append((r['r_info_type'],syms.get_symbol(r['r_info_sym']).name))
    require(imports == [(7,'_Unwind_Resume')], 'unwind import binding')
    rows = list(Cs(CS_ARCH_X86,CS_MODE_64).disasm(native,START))
    require(sum(r.size for r in rows)==len(native),'complete decoding')
    edges = [(hex(r.address),r.op_str) for r in rows if r.mnemonic.startswith('j')]
    require(edges == [tuple(x) for x in observed['branches']], 'CFG edges')
    boundaries = {r.address for r in rows}
    require(all(int(dst,16) in boundaries for _,dst in edges),'CFG destination')
    require([(hex(r.address),r.op_str) for r in rows if r.mnemonic=='call'] == [('0x2506b13','0x2387b20'),('0x2506b4b','0x63f0a50')],'complete call list')
    version = run(['rustc','--version']).strip()
    require(version.startswith('rustc 1.95.0 '), 'compiler pin')
    print(version)
    with tempfile.TemporaryDirectory(prefix='collector-',dir=ROOT/'work') as temporary:
        build = Path(temporary)
        objects = []
        for i in range(2):
            obj = build/f'collector-{i}.o'
            run(['rustc','--edition=2021','--crate-type=lib','--emit=obj','-C','opt-level=3','-C','panic=unwind','-C','relocation-model=static',str(HERE/'collector.rs'),'-o',str(obj)])
            source = ELFFile(io.BytesIO(obj.read_bytes()))
            body = source.get_section_by_name('.text.collect_history_keys').data()
            relsec = source.get_section_by_name('.rela.text.collect_history_keys')
            syms = source.get_section(relsec['sh_link'])
            rels = [(r['r_offset'],syms.get_symbol(r['r_info_sym']).name,r['r_addend'],r['r_info_type']) for r in relsec.iter_relocations()]
            require(rels == [(84,'next_key',-4,4),(140,'_Unwind_Resume',-4,4)],'exact relocation set')
            require(body.hex() == observed['compiler_hex'], 'raw compiler bytes')
            placed = relocate(body,rels,BINDINGS)
            same(placed,native)
            objects.append(body)
        same(*objects)
        rejected = 0
        for offset in range(len(native)):
            corrupt = bytearray(placed); corrupt[offset] ^= 1
            try: same(corrupt,native)
            except ValueError: rejected += 1
        require(rejected==len(native),'body corruption controls')
        for name in BINDINGS:
            bad = dict(BINDINGS); bad[name] += 1
            try: same(relocate(body,rels,bad),native)
            except ValueError: pass
            else: raise ValueError('wrong call destination accepted')
        for truncated in (placed[:-1],placed+b'\xcc'):
            try: same(truncated,native)
            except ValueError: pass
            else: raise ValueError('extent control accepted')
        print(json.dumps({'target_sha256':PIN,'bytes':len(native),'raw_equal':sum(a==b for a,b in zip(body,native)),'relocated_equal':len(native),'relocations':rels,'byte_controls_rejected':rejected,'wrong_call_controls':2,'extent_controls':2,'repeat_builds':2},sort_keys=True))
        for opt in ('0','3'):
            test = build/f'tests-{opt}'
            run(['rustc','--edition=2021','--test','-C',f'opt-level={opt}','-C','panic=unwind',str(HERE/'tests.rs'),'-o',str(test)])
            print('Rust tests opt-level='+opt)
            print(run([str(test),'--test-threads=1']).strip())
        mutants = {
            'lost-unwind-publication': ('*self.destination = self.length;', 'if !std::thread::panicking() { *self.destination = self.length; }', 'unwind_publishes_only_completed_copies'),
            'nineteen-byte-copy': ('core::ptr::copy_nonoverlapping(key, destination, 1);', 'core::ptr::copy_nonoverlapping(key.cast::<u8>(), destination.cast::<u8>(), 19);', 'normal_boundaries_and_full_key_width'),
        }
        for label, (old,new,test_name) in mutants.items():
            directory = build/label
            directory.mkdir()
            original = (HERE/'collector.rs').read_text(encoding="utf-8")
            require(original.count(old)==1, 'mutation anchor')
            (directory/'collector.rs').write_text(original.replace(old,new), encoding="utf-8")
            (directory/'tests.rs').write_bytes((HERE/'tests.rs').read_bytes())
            executable = directory/'tests'
            run(['rustc','--edition=2021','--test','-C','opt-level=3','-C','panic=unwind',str(directory/'tests.rs'),'-o',str(executable)])
            result = subprocess.run([str(executable),test_name,'--exact'],capture_output=True,text=True)
            require(result.returncode != 0 and 'test result: FAILED' in result.stdout, 'semantic mutant survived: '+label)
            print('Rejected Rust semantic mutant: '+label)
    print('PASS: static identity of collector body; helper behavior and unwind tables remain separate.')
if __name__ == '__main__': main()
