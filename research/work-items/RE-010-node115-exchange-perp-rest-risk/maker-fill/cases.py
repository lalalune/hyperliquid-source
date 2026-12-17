for pc,dest in [(0x23ed233,0x25da3e0),(0x23edc8e,0x23ce3e0),(0x23d025e,0x23f6680)]:
    assert x.decode(Cycle(image).read_code,pc).target==dest
    a,b=image.fde(dest)
    print("call",hex(pc),hex(dest),"fde",hex(a),hex(b),v.digest(v.blob(image,a,b-a)))
cpu=Cycle(image)
for asset in (0,10001):
    for side in (0,1):
        for present in (-1,0,1):
            f=v.Fixture(asset=asset,side=side,quantity=25,requested=25,price=48000,present=present)
            for filled in (1,12,24,25):
                state=cpu.cycle(f,filled)
                assert cpu.queued==(filled==25)
                print("input",f.line(),filled)
                print("target",cpu.live,8-cpu.queued,state)
for pc,old,new in [(0x23ed5dd,0x85,0x84),(0x23cfeac,0x38,0x30)]:
    assert v.blob(image,pc,1)==bytes([old])
    test=Cycle(image,{pc:new})
    state=test.cycle(f,25)
    assert state!=cpu.cycle(f,25)
    print("mutation",hex(pc),old,new,test.queued,state)
