sys.path.insert(0,"tools")
import book_slab_link_115 as slab
elf=slab.load_image_checked()
slab.JELEM["insert-a1"]=slab.journal_elem(elf,0x23cd2d0)
rig=slab.Rig(elf,"insert-a1",0x23cd2d0,"insert")
cpu=Cycle(image)
for asset in (0,10001):
    for side in (0,1):
        for present in (-1,0,1):
            for requested in (25,26,91):
                f=v.Fixture(asset=asset,side=side,quantity=25,requested=requested,
                            price=48000,present=present,reduce=1,pos=25 if side else -25)
                for filled in (0,12,24):
                    state=cpu.cycle(f,filled)
                    assert cpu.stored==(25,25,requested) and cpu.forwarded==requested
                    print("input",f.line(),filled)
                    print("target",*cpu.stored,state)
for pc,old,new in [(0x23ee1fc,0xb8,0xb0),(0x23cfeac,0x38,0x30)]:
    assert v.blob(image,pc,1)==bytes([old])
    test=Cycle(image,{pc:new})
    state=test.cycle(f,12)
    assert state!=cpu.cycle(f,12)
    print("mutation",hex(pc),old,new,test.stored,test.forwarded,state)
