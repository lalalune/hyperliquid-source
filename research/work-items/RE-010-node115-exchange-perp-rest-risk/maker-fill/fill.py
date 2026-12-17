        m.write(slot+0xb0,8,f.price)
        m.write(slot+0xd2,1,f.side)
        m.write(slot+0xf0,8,123)
        m.put_bytes(slot+0xf8,v.ADDRESS)
        m.write(sp+0xf20,8,self.filled)
        m.write(book+0x118,8,f.quantity)
        m.write(sp+0x48,8,slot)
        r[x.R12]=slot
        self.linear(0x23ed1dc,0x23ed1ef)
        assert not self.cf
        r[x.RDI]=slot
        r[x.R15]=book+0x118
        self.linear(0x25da3f1,0x25da3fb)
        self.linear(0x25da40a,0x25da41b)
        self.linear(0x25da4ab,0x25da4b1)
        assert not self.cf
        self.linear(0x25da4d6,0x25da4df)
        assert not self.cf
        self.linear(0x25da4e1,0x25da4e4)
        self.total=m.read(book+0x118,8)
        self.live=m.read(slot+0xe0,8)
        vec=book+0x500
        for k,val in [(0x170,1),(0x178,vec),(0x180,0),(0x18,book)]:
            m.write(sp+k,8,val)
        self.linear(0x23ed5c9,0x23ed673)
        self.queued=m.read(sp+0x180,8)
        if not self.queued:
            return result
        self.linear(0x23edad3,0x23edae8)
        self.copy(0x23edae8)
        self.linear(0x23edbc9,0x23edbde)
        self.copy(0x23edbde)
        self.linear(0x23edc39,0x23edc9c)
        self.linear(0x23edc9c,0x23edcd2)
        self.linear(0x23edcfe,0x23edd13)
        self.linear(0x23edc6d,0x23edc8e)
        assert (r[x.RSI],m.bytes_at(r[x.RDX],20),r[x.R9])==(123,v.ADDRESS,1)
