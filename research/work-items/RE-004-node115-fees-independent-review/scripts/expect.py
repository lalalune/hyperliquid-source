"25-byte `expecting` bodies: is the text that the node's operand reaches also reached by one of the matching compiled bodies?"
exec(open("work/r/rbcheck.py").read().split("out=[]; tot=")[0])
for st in (0x2773550,0x292cd70,0x36ccf70,0x3c4d370,0x5616630,0x5616810):
    r=next(R[k] for k in R if int(R[k]["start"],16)==st); t=N.rd(st,25); off,_,va=r["unmasked"][0]
    n=struct.unpack_from('<I',t,t.index(b'\xba')+1)[0] if b'\xba' in t else 0
    want=N.rd(va,n); got=set(); P=pat(t,[off],st)
    for f in files('expecting'):
        if not is_exe(f):  continue
        b=open(f,'rb').read(); E=Elf(f)
        for m in P.finditer(b):
            o=m.start()
            for lo,hi,o2,k in E.alloc:
                if o2<=o<o2+hi-lo: a=lo+o-o2
            y=a+off+4+struct.unpack('<i',E.rd(a+off,4))[0]; got.add(E.rd(y,n))
    a_o=b''.join(open(f,'rb').read() for f in files('expecting'))
    print(hex(st),want,'reached by a compiled body of the linked harness' if want in got else ('text present in the object' if want in a_o else 'TEXT NOT FOUND'),len(got))
