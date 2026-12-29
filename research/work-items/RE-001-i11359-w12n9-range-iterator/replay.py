#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Static target inspection and execution of independently compiled synthetic tests only."""
import hashlib, io, json, subprocess, tempfile
from pathlib import Path
from elftools.elf.elffile import ELFFile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
P=Path(__file__).resolve().parent

def require(ok, message):
    if not ok: raise RuntimeError(message)
def run(args):
    p=subprocess.run(args,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
    require(p.returncode==0, p.stdout)
    return p.stdout

def obligations(raw):
    # Full-body hash is checked separately. These bytes bind the newly closed
    # internal-node ascent/descent and cursor publication, without executing them.
    pins={0x4e18ce0:'488b8ab0000000',0x4e18cf0:'48ffc6',
          0x4e18cf3:'0fb78210010000',0x4e18cfd:'663b8112010000',
          0x4e18d09:'48c1e204',0x4e18d16:'4981c020010000',
          0x4e18d20:'4983e207',0x4e18d33:'4d8d8118010000',
          0x4e18dbb:'4983c2f8',0x4e18dc5:'4805b8000000',
          0x4e18dce:'4c894f08',0x4e18dd2:'48c7471000000000',
          0x4e18dda:'48897718'}
    for a,h in pins.items():
        off=a-0x4e18c50
        require(raw[off:off+len(bytes.fromhex(h))]==bytes.fromhex(h),hex(a))
    return pins

def main():
    rec=json.loads((P/'target.json').read_text(encoding="utf-8"))
    root=next((q for q in P.parents if (q/'artifacts/node/115/hl-node').is_file()),None)
    require(root is not None,'missing authenticated target')
    b=(root/'artifacts/node/115/hl-node').read_bytes()
    require(hashlib.sha256(b).hexdigest()==rec['target_sha256'],'target digest')
    elf=ELFFile(io.BytesIO(b)); text=elf.get_section_by_name('.text')
    a,z=rec['start'],rec['end']; offset=text['sh_offset']+a-text['sh_addr']
    require(offset==rec['file_offset'],'ELF coordinate')
    raw=b[offset:offset+z-a]
    require(raw==bytes.fromhex((P/'target.hex').read_text(encoding="utf-8")),'saved bytes')
    require(hashlib.sha256(raw).hexdigest()==rec['body_sha256'],'body hash')
    # The pinned raw FDE and its parsed PC range are checked independently of body bytes.
    cie_raw=bytes.fromhex(rec['cie_hex']); coff=rec['cie_file_offset']
    require(b[coff:coff+len(cie_raw)]==cie_raw,'CIE record')
    fde_raw=bytes.fromhex(rec['fde_hex']); foff=rec['fde_file_offset']
    require(b[foff:foff+len(fde_raw)]==fde_raw,'FDE record')
    # This CIE uses pcrel sdata4 encoding; FDE header is length, CIE delta,
    # initial-location signed delta, address-range u32.
    start=rec['fde']['fde']+8+int.from_bytes(fde_raw[8:12],'little',signed=True)
    require((start,start+int.from_bytes(fde_raw[12:16],'little'))==(a,z),'FDE extent')
    ins=list(Cs(CS_ARCH_X86,CS_MODE_64).disasm(raw,a))
    require(sum(i.size for i in ins)==len(raw),'instruction completeness')
    pins=obligations(raw)
    for addr in pins:
        altered=bytearray(raw); altered[addr-a]^=1
        try: obligations(altered)
        except RuntimeError: pass
        else: raise RuntimeError('operand control accepted')
    caller=rec['caller']
    co=caller['file_offset']; call=bytes.fromhex(caller['hex'])
    require(b[co:co+len(call)]==call,'collector call bytes')
    require(call[0]==0xe8 and caller['va']+5+int.from_bytes(call[1:],'little',signed=True)==a,'collector call destination')
    print('target',rec['target_sha256'],'FDE',hex(a),hex(z),'instructions',len(ins))
    print('internal-tree operand controls rejected:',len(pins))
    bodies=[]
    with tempfile.TemporaryDirectory(prefix='.replay-',dir=P) as tmp:
        tmp=Path(tmp)
        for build in ['a','b']:
            d=tmp/build; d.mkdir(); src=d/'probe.rs'; src.write_bytes((P/'probe.rs').read_bytes())
            obj=d/'probe.o'
            cmd=['rustc','+1.95.0','--crate-type','lib','--emit=obj','-C','opt-level=3','-C','panic=unwind',str(src),'-o',str(obj)]
            run(cmd)
            out=ELFFile(io.BytesIO(obj.read_bytes())); sec=out.get_section_by_name('.text.next_row'); body=sec.data();bodies.append(body)
            require(body==bytes.fromhex((P/'candidate.hex').read_text(encoding="utf-8")),'candidate body changed: review comparison')
            require(len(body)==437,'candidate extent changed: review comparison')
            print('build',build,'target_extent',len(raw),'source_extent',len(body),'raw_equal',body==raw,'source_sha256',hashlib.sha256(body).hexdigest())
            require(body!=raw,'unexpected identity; review before credit')
            for opt in ['0','3']:
                exe=d/('tests'+opt)
                run(['rustc','+1.95.0','--test','-C','opt-level='+opt,str(src),'-o',str(exe)])
                print(run([str(exe)]).strip())
        require(bodies[0]==bodies[1],'two-build code mismatch')
        # A wrong traversal direction must fail the same synthetic boundary tests.
        bad=tmp/'mutant.rs'; bad.write_text((P/'probe.rs').read_text(encoding="utf-8").replace('Range::Tree(rows) => rows.next(),','Range::Tree(rows) => rows.next_back(),'), encoding="utf-8")
        exe=tmp/'mutant'
        run(['rustc','+1.95.0','--test','-C','opt-level=3',str(bad),'-o',str(exe)])
        res=subprocess.run([str(exe)],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
        require(res.returncode!=0 and 'tree_internal_successors_and_range_end ... FAILED' in res.stdout,'semantic mutation escaped')
        print('reverse-tree semantic control: rejected')
    print('PASS: static obligations and typed synthetic tests; complete byte comparison is EXTENT MISMATCH, no masks or equivalence claim')
if __name__=='__main__': main()
