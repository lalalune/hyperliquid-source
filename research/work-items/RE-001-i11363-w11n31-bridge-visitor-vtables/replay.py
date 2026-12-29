#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Static target reads; compile/run only independently authored offline tests."""
from pathlib import Path
import bisect, hashlib, io, json, re, struct, subprocess, tempfile
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
from elftools.dwarf.callframe import FDE
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

P = Path(__file__).resolve().parent
ROOT = P.parents[2]
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
FLAGS = ['--edition=2021', '--crate-type=lib', '--emit=obj', '-C', 'opt-level=3', '-C', 'codegen-units=1', '-C', 'symbol-mangling-version=v0']

def check(v, message):
    if not v:
        raise ValueError(message)

def sha(b):
    return hashlib.sha256(b).hexdigest()

def rejected(f):
    try:
        f()
    except (ValueError, struct.error):
        return 1
    raise ValueError('negative control accepted')

def validate_table(raw, relocations, method):
    check(len(raw) == 32, 'vtable extent')
    check(struct.unpack('<4Q', raw) == (0, 0, 1, 0), 'vtable metadata')
    check(relocations == [(24, 8, 0, method)], 'method relocation binding')

def main():
    data = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    check(sha(data) == DIGEST, 'target digest')
    elf = ELFFile(io.BytesIO(data))
    sections = list(elf.iter_sections())
    def read(va, n):
        for sec in sections:
            if sec['sh_type'] != 'SHT_NOBITS' and sec['sh_addr'] <= va and va+n <= sec['sh_addr']+sec['sh_size']:
                off = sec['sh_offset'] + va - sec['sh_addr']
                return data[off:off+n]
        raise ValueError('VA outside file-backed section')
    seeds = json.loads((P/'seeds.json').read_text(encoding="utf-8"))
    methods = {va: label for label, vas in seeds.items() for va in vas}
    check(len(seeds) == 18 and len(methods) == 54, 'seed scope changed')
    dr = elf.get_section_by_name('.data.rel.ro')
    reloc = list(elf.get_section_by_name('.rela.dyn').iter_relocations())
    fdes = {x['initial_location']: x['address_range'] for x in elf.get_dwarf_info().EH_CFI_entries() if isinstance(x, FDE)}
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    formatter_records = []
    # Verify the complete previously registered formatter functions independently.
    # The literal address is decoded from the sole RIP-relative LEA. No target code
    # is copied into the independently compiled object.
    for va, label in sorted(methods.items()):
        check(fdes.get(va) == 25, 'formatter FDE extent')
        raw = read(va, 25)
        ins = list(md.disasm(raw, va))
        check([(x.mnemonic, x.op_str) for x in ins[:3]] == [
            ('mov','rdi, qword ptr [rsi]'), ('mov','rax, qword ptr [rsi + 8]'),
            ('mov','rax, qword ptr [rax + 0x18]')], 'formatter writer dispatch')
        check(raw[11:14] == b'\x48\x8d\x35' and raw[18] == 0xba and raw[23:] == b'\xff\xe0', 'formatter tail shape')
        literal = va + 18 + struct.unpack('<i', raw[14:18])[0]
        n = struct.unpack('<I', raw[19:23])[0]
        check(n == len(label) and read(literal, n) == label.encode(), 'formatter label')
        formatter_records.append(dict(va=hex(va), extent=25, label=label, literal_va=hex(literal), raw=raw.hex(),
            disassembly=[f'{i.address:x}: {i.mnemonic} {i.op_str}' for i in ins]))
    tables = []
    for r in reloc:
        if r['r_addend'] not in methods:
            continue
        addr = r['r_offset']-24
        check(dr['sh_addr'] <= addr and addr+32 <= dr['sh_addr']+dr['sh_size'], 'table outside RELRO')
        rows = [(q['r_offset']-addr, q['r_info_type'], q['r_info_sym'], q['r_addend']) for q in reloc if addr <= q['r_offset'] < addr+32]
        raw = read(addr,32)
        validate_table(raw,rows,r['r_addend'])
        check(addr % 8 == 0, 'target table alignment')
        tables.append(dict(va=hex(addr), file_offset=hex(dr['sh_offset']+addr-dr['sh_addr']), size=32,
            object_size=0, object_alignment=1, method_va=hex(r['r_addend']), label=methods[r['r_addend']],
            raw=raw.hex(), relocation=rows))
    check(len(tables) == 73, 'complete seed-family table count')
    # Direct RIP-relative LEA xrefs, located by instruction pattern then decoded.
    addresses = {int(t['va'],16):t for t in tables}
    for t in tables: t['lea_xrefs'] = []
    tx = elf.get_section_by_name('.text'); code=tx.data(); base=tx['sh_addr']
    for match in re.finditer(rb'\x48\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]', code):
        o=match.start()
        if o+7 > len(code): continue
        dest=base+o+7+struct.unpack_from('<i',code,o+3)[0]
        if dest in addresses:
            ins=list(md.disasm(code[o:o+7],base+o))
            check(len(ins)==1 and ins[0].size==7,'LEA decode')
            addresses[dest]['lea_xrefs'].append(dict(va=hex(base+o), raw=code[o:o+7].hex(), instruction=ins[0].mnemonic+' '+ins[0].op_str))
    starts=sorted(fdes); boundaries={}
    for t in tables:
        verified=[]
        for x in t['lea_xrefs']:
            va=int(x['va'],16); index=bisect.bisect_right(starts,va)-1
            if index < 0: continue
            start=starts[index]; length=fdes[start]
            if not start <= va < start+length: continue
            if start not in boundaries:
                boundaries[start]={i.address for i in md.disasm(read(start,length),start)}
            if va in boundaries[start]:
                x['containing_fde_start']=hex(start)
                verified.append(x)
        t['lea_xrefs']=verified
    check(all(t['lea_xrefs'] for t in tables), 'table lacks instruction-boundary code witness')
    with tempfile.TemporaryDirectory(prefix='.build-', dir=P) as tmp:
        tmp=Path(tmp)
        # Same relative source path in both invocations; no target bytes in build input.
        (tmp/'visitors.rs').write_bytes((P/'visitors.rs').read_bytes())
        for out in ('one.o','two.o'):
            subprocess.run(['rustc','+1.95.0',*FLAGS,'visitors.rs','-o',out],cwd=tmp,check=True)
        objdata=(tmp/'one.o').read_bytes()
        check(objdata == (tmp/'two.o').read_bytes(), 'two-build determinism')
        obj=ELFFile(io.BytesIO(objdata)); symtab=obj.get_section_by_name('.symtab')
        def objrels(index):
            return [(r,symtab.get_symbol(r['r_info_sym'])) for sec in obj.iter_sections()
                    if isinstance(sec,RelocationSection) and sec['sh_info']==index for r in sec.iter_relocations()]
        builds={}
        for label in seeds:
            name=label.split()[-1]
            anchor=symtab.get_symbol_by_name('VT_'+name)[0]
            ars=objrels(anchor['st_shndx'])
            check(len(ars)==1, 'fat pointer must have one vtable relocation')
            ar, vs=ars[0]
            check(ar['r_offset']==8 and ar['r_info_type']==1 and ar['r_addend']==0,'fat pointer vtable reference')
            table_sec=obj.get_section(vs['st_shndx'])
            table=table_sec.data()
            trs=objrels(vs['st_shndx'])
            check(len(trs)==1,'built vtable method count')
            tr, fs=trs[0]
            check((tr['r_offset'],tr['r_info_type'],tr['r_addend'])==(24,1,0),'built method relocation')
            check(str(len(name))+name in fs.name and '9expecting' in fs.name,'built method symbol owner '+name+' '+fs.name)
            validate_table(table,[(24,8,0,0)],0)
            check(table_sec['sh_addralign']==8,'built vtable alignment')
            fsec=obj.get_section(fs['st_shndx']); body=fsec.data()[fs['st_value']:fs['st_value']+fs['st_size']]
            frs=objrels(fs['st_shndx'])
            # Fresh non-LTO code deliberately retained: 21, not target 25 bytes.
            check(len(body)==21 and len(frs)==2,'fresh formatter shape')
            check(body[:3]==b'\x48\x89\xf7' and body[10]==0xba and body[15:17]==b'\xff\x25','fresh formatter dispatch')
            check(struct.unpack('<I',body[11:15])[0]==len(label),'fresh formatter literal length')
            check([(r['r_offset'],r['r_info_type'],r['r_addend']) for r,s in frs]==[(6,2,-4),(17,9,-4)],'fresh formatter relocations')
            lr,ls=frs[0]; string=obj.get_section(ls['st_shndx']).data()[ls['st_value']:]
            check(string==label.encode(),'fresh formatter literal binding')
            check('Formatter' in frs[1][1].name and '9write_str' in frs[1][1].name,'fresh formatter write_str helper')
            builds[label]=dict(table_raw=table.hex(), section=table_sec.name, section_alignment=table_sec['sh_addralign'],
                method_symbol=fs.name, method_raw=body.hex(), method_extent=len(body),
                method_relocations=[dict(offset=r['r_offset'],type=r['r_info_type'],addend=r['r_addend'],symbol=s.name) for r,s in frs])
        subprocess.run(['rustc','+1.95.0','--edition=2021','--test','visitors.rs','-o','tests'],cwd=tmp,check=True)
        testlog=subprocess.check_output([str(tmp/'tests'),'--nocapture','--test-threads=1'],text=True)
        testlog=re.sub(r'finished in [0-9.]+s', 'finished in <elapsed>s', testlog)
    controls=0
    for t in tables:
        raw=bytes.fromhex(t['raw']); method=int(t['method_va'],16); rows=[tuple(x) for x in t['relocation']]
        built=bytes.fromhex(builds[t['label']]['table_raw'])
        check(raw==built,'raw RELRO mismatch')
        # Resolve only the compiler-declared method relocation using label+copy binding.
        rebuilt=built[:24]+struct.pack('<Q',method)
        observed=raw[:24]+struct.pack('<Q',rows[0][3])
        check(rebuilt==observed,'resolved table mismatch')
        t['resolved_raw']=observed.hex()
        for i in range(32):
            b=bytearray(raw);b[i]^=1
            controls+=rejected(lambda b=b:validate_table(b,rows,method))
        for length in (0,23,24,31,33):
            b=(raw+b'\0')[:length]
            controls+=rejected(lambda b=b:validate_table(b,rows,method))
        for bad in ([],[(16,8,0,method)],[(24,1,0,method)],[(24,8,1,method)],[(24,8,0,method+16)],rows*2):
            controls+=rejected(lambda bad=bad:validate_table(raw,bad,method))
        # Same-shape, wrong visitor method is rejected too.
        other=next(v for v in methods if methods[v]!=t['label'])
        controls+=rejected(lambda:validate_table(raw,[(24,8,0,other)],method))
    report=dict(target_sha256=DIGEST, seed_sha256=sha((P/'seeds.json').read_bytes()), source_sha256=sha((P/'visitors.rs').read_bytes()),
        compiler=subprocess.check_output(['rustc','+1.95.0','--version'],text=True).strip(), flags=FLAGS, object_sha256=sha(objdata),
        tables=tables, formatters=formatter_records, built=builds,
        results=dict(tables=73, labels=18, target_methods=54, raw_equal_tables=73,resolved_equal_tables=73,
            table_bytes=2336, method_relocation_bytes=584, controls_rejected=controls,
            method_body_identity=False, fresh_method_extent=21, target_method_extent=25, two_build_equal=True),
        rust_tests=testlog)
    expected=P/'observations.json'
    rendered=json.dumps(report,indent=2,sort_keys=True)+'\n'
    if expected.exists():
        check(expected.read_text(encoding="utf-8")==rendered,'stored observations differ')
    else:
        expected.write_text(rendered, encoding="utf-8")
    print(json.dumps(report['results'],indent=2))
    print(testlog.rstrip())

if __name__=='__main__': main()
