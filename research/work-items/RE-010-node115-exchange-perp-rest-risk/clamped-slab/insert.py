        # Continue from the two actual stores. Set other fields needed by
        # cancellation and use the caller's record copy before the slab call.
        m.write(slot+0xb0,8,f.price)
        m.write(slot+0xd2,1,f.side)
        self.linear(0x23ee97e,0x23ee996)
        self.copy(0x23ee996)
        self.linear(0x23ee99c,0x23ee9ca)
        assert r[x.RSI] == sp+0x410
        call = v.blob(image,0x23ee9ca,5)
        assert call[0]==232 and 0x23ee9cf+int.from_bytes(call[1:],"little",signed=True)==rig.va
        panic,events,heap,index = rig.run(dict(
            O=m.bytes_at(r[x.RSI],slab.ENT), L=bytes(128), ents=[], scap=1,
            count=0,nxt=0,jcap=1,jents=[],T=0,A=f.asset,tag=m.read(sp,8),idx=0))
        assert panic is None and index==0 and not events
        self.stored = tuple(slab.q(heap,i) for i in
                            (slab.OFF_T,slab.SLAB_AT+224,slab.SLAB_AT+232))
        for i in range(0,slab.ENT,8):
            m.write(slot+i,8,slab.q(heap,slab.SLAB_AT+i))
        m.write(slot+224,8,self.stored[1]-self.filled)
