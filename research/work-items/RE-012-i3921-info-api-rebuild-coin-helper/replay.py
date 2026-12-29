#!/usr/bin/env python3
"""MIT. Static-only full coin-entry FDE placement; no captured-code execution."""
import argparse, hashlib, importlib.util, io, json, struct, sys
from pathlib import Path
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile
sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from fde_extents import fde_extents
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
def digest(b): return hashlib.sha256(b).hexdigest()
def require(ok, message):
    if not ok: raise ValueError(message)
def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--objects', type=Path)
    args = parser.parse_args()
    out = ROOT / 'work/worker42-coin-replay'
    out.mkdir(parents=True, exist_ok=True)
    for path, expected in json.loads((HERE/'inputs.json').read_text(encoding="utf-8")).items():
        require(digest((ROOT/path).read_bytes()) == expected, 'input digest: '+path)
    rec = json.loads((HERE/'compiler-record.json').read_text(encoding="utf-8"))
    previous = ROOT/'research/work-items/RE-010-alt-action-serializers'
    start, end = rec['start'], rec['end']
    source = (previous/'bodies.bin').read_bytes()[rec['source_offset']:rec['source_offset']+end-start]
    require(digest(source) == rec['source_body_sha256'], 'compiler source body digest')
    fresh = []
    if args.objects:
        spec = importlib.util.spec_from_file_location('old_rebuild', previous/'rebuild.py')
        module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
        for path in sorted(args.objects.rglob('*.o')):
            if path.read_bytes()[:4] != b'\x7fELF': continue
            functions, _ = module.read_object(path)
            for name, body, fields in functions:
                if body != source: continue
                require([r for r, _ in fields] == rec['relocations'], 'fresh ELF relocation geometry')
                require([[kind, module.short(value) if kind=='symbol' else value] for _, (kind,value) in fields] == rec['refers'], 'fresh ELF relocation referents')
                fresh.append(dict(object=path.name, symbol=name, sha256=digest(body), raw_referents=[list(ref) for _, ref in fields]))
        require(fresh, 'fresh compiler produced recorded full body')
    data = (ROOT/'artifacts/node/115/hl-node').read_bytes()
    require(digest(data) == SHA, 'target digest')
    elf = ELFFile(io.BytesIO(data))
    segments = [s for s in elf.iter_segments() if s['p_type'] == 'PT_LOAD']
    def rd(address, length):
        for s in segments:
            if s['p_vaddr'] <= address and address+length <= s['p_vaddr']+s['p_filesz']:
                offset = s['p_offset']+address-s['p_vaddr']
                return data[offset:offset+length]
        raise ValueError('unbacked address')
    frames = {f['start']:f['end'] for f in fde_extents(data)[1]}
    md = Cs(CS_ARCH_X86, CS_MODE_64); md.detail = True
    observations = []
    def decode(address):
        body = rd(address, frames[address]-address)
        ops = list(md.disasm(body, address)); boundaries = {i.address for i in ops}
        require(sum(i.size for i in ops) == len(body), 'complete instruction decoding')
        branches = 0
        for i in ops:
            if i.mnemonic.startswith('j') and i.operands[0].type == 2:
                target = i.operands[0].imm
                if address <= target < frames[address]:
                    require(target in boundaries, 'internal CFG boundary'); branches += 1
        observations.append(f'FDE {address:#x}..{frames[address]:#x}: {len(ops)} instructions; {branches} internal branches')
        return {i.address-address:i for i in ops}
    # Disjoint map-entry witness constrains panic references independently of the measured body.
    witness = decode(0x2ebb830)
    def rip(i):
        require(i.disp_size == 4, 'disp32 witness')
        return i.address+i.size+i.disp
    require([witness[o].mnemonic for o in (194,201,213)] == ['lea','lea','call'], 'witness instructions')
    message, location, panic = [rip(witness[o]) for o in (194,201,213)]
    links = {r['r_offset']:r['r_addend'] for r in elf.get_section_by_name('.rela.dyn').iter_relocations() if r['r_info_type']==8}
    require(rd(message,40) == bytes.fromhex(rec['refers'][2][1]), 'panic literal')
    require(rd(location,8) == bytes(8), 'RELA pointer slot')
    require(struct.unpack('<QII',rd(location+8,16)) == (59,641,42), 'panic location tuple')
    require(rd(links[location],59) == b'/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json/src/ser.rs', 'panic source filename')
    require(links[panic] == 0x1680e60 and links[panic] in frames, 'panic GOT binding')
    helpers = json.loads((HERE/'helpers.json').read_text(encoding="utf-8"))
    for helper in helpers:
        s = helper['source']; body = (ROOT/s['path']).read_bytes()[s['offset']:s['offset']+s['length']]
        require(digest(body) == s['body_sha256'] == helper['target_body_sha256'], 'helper digest')
        require(frames[helper['start']] == helper['end'] and body == rd(helper['start'],len(body)), 'full helper equality')
    dests = [helpers[0]['start']]*2+[message,location,panic]+[helpers[1]['start']]*6
    require(len(rec['relocations']) == len(dests) == 11, 'relocation count')
    linked = bytearray(source); bindings = []
    for r, dest, ref in zip(rec['relocations'], dests, rec['refers']):
        require(r['kind'] in (2,4,9) and r['width']==4 and r['addend']==-4, 'relocation geometry')
        offset = r['offset']
        struct.pack_into('<i',linked,offset,dest+r['addend']-(start+offset))
        bindings.append(dict(**r,destination=hex(dest),referent=ref))
    require(frames[start] == end == start+len(linked), 'full FDE extent')
    target = rd(start,end-start)
    def accept(candidate, address=start, stop=end):
        return frames.get(address)==stop and len(candidate)==stop-address and candidate==rd(address,stop-address)
    require(accept(linked), 'complete raw equality without masks')
    ops = decode(start)
    # Check operands correspond to actual decoded calls / RIP-relative references.
    for r in bindings:
        i = next(i for i in ops.values() if i.address <= start+r['offset'] < i.address+i.size)
        require((i.mnemonic=='call' and i.imm_offset==r['offset']-(i.address-start)) or i.disp_offset==r['offset']-(i.address-start), 'relocation instruction field')
        observations.append(f'{i.address:#x} {i.bytes.hex()} {i.mnemonic} {i.op_str}')
    caller = decode(0x2f06b30); call = caller[76]
    require(call.mnemonic=='call' and call.operands[0].imm==start, 'position coin caller')
    # String value is read from its pointer/length words, unlike the unsigned time payload.
    require(ops[166].mnemonic=='mov' and ops[166].op_str=='rsi, qword ptr [rbx + 8]', 'String pointer load')
    require(ops[170].mnemonic=='mov' and ops[170].op_str=='rdx, qword ptr [rbx + 0x10]', 'String length load')
    observations.append(f'{call.address:#x} {call.bytes.hex()} {call.mnemonic} {call.op_str}')
    observations.append(f'Location {location:#x}: {rd(location,24).hex()}; RELATIVE {links[location]:#x}; panic GOT {panic:#x} -> {links[panic]:#x}')
    for index in range(len(linked)):
        bad = bytearray(linked); bad[index] ^= 1
        require(not accept(bad), 'byte corruption rejected')
    for r in bindings:
        bad = bytearray(linked); off=r['offset']
        struct.pack_into('<i',bad,off,struct.unpack_from('<i',bad,off)[0]+8)
        require(not accept(bad), 'wrong relocation rejected')
    for address, stop in ((start-1,end-1),(start+1,end+1),(start,end-1),(start,end+1)):
        require(not accept(linked,address,stop), 'boundary corruption rejected')
    for r in bindings[:2]:
        bad = bytearray(linked)
        struct.pack_into('<i',bad,r['offset'],0x2eac1f0-(start+r['offset']+4))
        require(not accept(bad), 'integer writer substitution rejected')
    result = dict(target_sha256=SHA,start=hex(start),end=hex(end),source_sha256=digest(source),linked_sha256=digest(linked),raw_equal_before=sum(a==b for a,b in zip(source,target)),raw_equal_after=len(linked),normalization_masks=[],bindings=bindings,prior_helpers_raw_equal_bytes=sum(h['end']-h['start'] for h in helpers),controls=dict(byte_flips=len(linked),relocation_shifts=11,boundary_changes=4,wrong_payload_calls=2),fresh_compiler_matches=fresh)
    (out/'comparison.json').write_text(json.dumps(result,indent=2)+'\n', encoding="utf-8")
    (out/'observations.txt').write_text('\n'.join(observations)+'\n', encoding="utf-8")
    (out/'linked.bin').write_bytes(linked)
    print(f"PASS {result['raw_equal_before']} -> {len(linked)}/{len(linked)} raw bytes; 11 relocations; 694 prior helper bytes; 549 corruption controls; {len(fresh)} fresh object matches")
if __name__ == '__main__': main()
