"""Static constructor comparison; executes only independently authored Rust tests."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import tempfile
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = importlib.util.spec_from_file_location('selector', ROOT/'research/work-items/RE-015-node115-info-api-response-selector/verify.py')
selector = importlib.util.module_from_spec(spec)
spec.loader.exec_module(selector)
START, END = 0x2f16100, 0x2f16162

def _strict_object_pairs_218_2334(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def sha(b): return hashlib.sha256(b).hexdigest()
def require(ok, why):
    if not ok: raise ValueError(why)

def build(directory, source):
    path = directory/'model.rs'
    path.write_text(source)
    cmd = ['rustc','+1.95.0','--edition=2021','--crate-name','market_constructor','-C','opt-level=3','--emit=obj',str(path),'-o',str(directory/'model.o')]
    subprocess.run(cmd, check=True)
    with (directory/'model.o').open('rb') as f:
        elf=ELFFile(f)
        section=elf.get_section_by_name('.text.market')
        symbol,=elf.get_section_by_name('.symtab').get_symbol_by_name('market')
        require(symbol['st_size']==section.data_size and symbol['st_value']==0,'whole source function')
        syms=elf.get_section_by_name('.symtab')
        rows=[]
        for r in elf.get_section_by_name('.rela.text.market').iter_relocations():
            sym=syms.get_symbol(r['r_info_sym']); sec=elf.get_section(sym['st_shndx'])
            rows.append(dict(offset=r['r_offset'],kind=r['r_info_type'],addend=r['r_addend'],width=4,symbol=sec.name,referenced_bytes=sec.data().hex()))
        return section.data(),rows

def compare(body, rows, node):
    require(node.fdes[START]==END and len(body)==END-START,'FDE extent')
    target=node.read(START,END-START)
    require([(r['offset'],r['kind'],r['addend']) for r in rows]==[(58,2,-4),(70,2,44),(85,4,-4)],'relocation shapes')
    bindings={}; reverse={}; mask=set()
    for i,r in enumerate(rows):
        o=r['offset']; effective=START+o+4+struct.unpack_from('<i',target,o)[0]
        base=effective-r['addend']-4
        expected=0x644428 if i<2 else 0x2ee6460
        require(base==expected,'destination')
        require(bindings.setdefault(r['symbol'],base)==base,'symbol maps to multiple destinations')
        require(reverse.setdefault(base,r['symbol'])==r['symbol'],'destination maps to multiple symbols')
        if i<2:
            require(r['symbol'].startswith('.rodata.') and bytes.fromhex(r['referenced_bytes'])==node.read(base,48),'literal content')
        else:
            require('collect' in r['symbol'],'collector symbol')
        mask.update(range(o,o+4))
    require(all(a==b for i,(a,b) in enumerate(zip(body,target)) if i not in mask),'non-relocation difference')
    # The dispatcher uses a relocated function pointer, not an address inferred from proximity.
    require(node.pointer(0x64e6d80)==START,'handler slot')
    call=node.read(0x29763d4,6)
    require(call[:2]==b'\xff\x15' and 0x29763da+struct.unpack_from('<i',call,2)[0]==0x64e6d80,'handler call')
    return dict(bytes=len(body),raw_equal_bytes=sum(a==b for a,b in zip(body,target)),relocation_bytes=len(mask),non_relocation_differences=0,bindings=bindings)

def main():
    p=argparse.ArgumentParser();p.add_argument('--rebuild',action='store_true');p.add_argument('--self-test',action='store_true');p.add_argument('--generate',action='store_true');args=p.parse_args()
    node=selector.Node(); source=(HERE/'model.rs').read_text()
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        tmp=Path(tmp);body,rows=build(tmp,source)
        result=compare(body,rows,node)
        # Equal literal symbols have a single base, though their relocation addends differ.
        doc=dict(target=dict(path=selector.NODE,sha256=selector.SHA),start=START,end=END,source_sha256=sha(source.encode()),body_sha256=sha(body),target_body_sha256=sha(node.read(START,END-START)),relocations=rows,comparison=result,collector_identity=False,registered_fdes=0,registered_bytes=0,claim='constructor-only candidate; collector equivalence unresolved',collector_source_bytes=len(bytes.fromhex(rows[2]['referenced_bytes'])),collector_target_bytes=node.fdes[0x2ee6460]-0x2ee6460)
        if args.generate:
            (HERE/'records.json').write_text(json.dumps(doc,indent=2)+'\n');(HERE/'bodies.bin').write_bytes(body)
        else:
            require(doc==json.loads((HERE/'records.json').read_text(), object_pairs_hook=_strict_object_pairs_218_2334),'record reproducibility')
            require(body==(HERE/'bodies.bin').read_bytes(),'body reproducibility')
        if args.self_test:
            controls=[source.replace('500_000_000_000','500_000_000_001'),source.replace('30_000_000_000_000','30_000_000_000_001')]
            for variant in controls:
                b,r=build(tmp,variant)
                try: compare(b,r,node)
                except ValueError: pass
                else: raise AssertionError('variant accepted')
            corrupt=bytearray(body);corrupt[35]^=1
            try: compare(corrupt,rows,node)
            except ValueError: pass
            else: raise AssertionError('operand corruption accepted')
            altered=[dict(r) for r in rows];altered[2]['symbol']=altered[0]['symbol']
            try: compare(body,altered,node)
            except ValueError: pass
            else: raise AssertionError('callee alias accepted')
            print('PASS: 2 compiled variants, operand corruption, conflicting symbol binding')
        path=tmp/'model.rs';path.write_text(source)
        subprocess.run(['rustc','+1.95.0','--edition=2021','--test',str(path),'-o',str(tmp/'tests')],check=True)
        subprocess.run([str(tmp/'tests')],check=True)
        print(json.dumps(result,sort_keys=True)); print('Collector body identity remains open; no captured code executed.')
if __name__=='__main__': main()
