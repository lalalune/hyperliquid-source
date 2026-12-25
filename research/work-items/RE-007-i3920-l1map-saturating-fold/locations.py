"""Print the panic Locations (file, line, column) whose address a function loads with lea (issue 3920).

usage: locations.py <elf> <start> <end>; pointers are taken from R_X86_64_RELATIVE addends."""
import sys,re,struct
from elftools.elf.elffile import ELFFile
f=open(sys.argv[1],'rb'); e=ELFFile(f); d=open(sys.argv[1],'rb').read()
segs=[(s['p_vaddr'],s['p_offset'],s['p_filesz']) for s in e.iter_segments() if s['p_type']=='PT_LOAD']
from elftools.elf.relocation import RelocationSection
R={}
for sec in e.iter_sections():
    if isinstance(sec,RelocationSection) and sec.name=='.rela.dyn':
        for r in sec.iter_relocations():
            if r['r_info_type']==8: R[r['r_offset']]=r['r_addend']
def rd(va,n):
    for v,o,sz in segs:
        if v<=va<v+sz: return d[o+va-v:o+va-v+n]
import subprocess
lo,hi=int(sys.argv[2],16),int(sys.argv[3],16)
lines=subprocess.check_output(['objdump','-d','--no-show-raw-insn','-M','intel','--start-address=%d'%lo,'--stop-address=%d'%hi,sys.argv[1]],text=True).split(chr(10))
seen=set()
for L in lines:
    m=re.match(r' *([0-9a-f]+):',L)
    if not m: continue
    a=int(m.group(1),16)
    if not lo<=a<hi: continue
    m2=re.search(r'# ([0-9a-f]+)',L)
    if m2 and 'lea' in L:
        t=int(m2.group(1),16)
        b=rd(t,24)
        if not b: continue
        p,n,ln=struct.unpack('<QQQ',b); p=R.get(t,p)
        if 0<n<200:
            s=rd(p,n)
            if s and all(32<=c<127 for c in s):
                k=(s,ln&0xffffffff,ln>>32)
                if k not in seen: seen.add(k); print(hex(a),s.decode(),ln&0xffffffff,ln>>32)
