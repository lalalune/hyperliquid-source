"""Serialize ordered logical inputs independently of traversal."""
import pathlib, runpy, struct
here=pathlib.Path(__file__).resolve().parent
ring=runpy.run_path(str(here.parent/"position-cross-ring/replay.py"))
h=ring["h"]
h.here=here
pack=struct.pack_into
L=1<<63

def expected(balance,products):
    clamp=ring["clamp"]
    for value,_ in products:
        balance=clamp(balance+value)
    total=clamp(balance-sum(abs(value)//div for value,div in products))
    base=clamp(clamp(total-321)+500000)
    price=float(clamp(base-2000000))/1e6/(-0.75)
    bits=struct.unpack("<Q",struct.pack("<d",price))[0] if 0<price<=1e15 else 0
    return f"2000000 666666 500000 {bits}"

def cases():
    for depth,width in [(0,1),(0,11),(1,1),(1,11),(2,2)]:
        for shift in range(9):
            for balance in [-L,-2000000,0,L-1]:
                asset,g,data,_=ring["case"](0,balance,-321,[])
                data.extend(bytes(500))
                products=[]
                def build(level,parent,edge):
                    addr=len(data)
                    data.extend(bytes(928))
                    n=width if parent==0 else 5
                    pack("<Q",data,addr+704,parent)
                    pack("<HH",data,addr+800,edge,n)
                    for i in range(n+1):
                        if level:
                            child=build(level-1,addr,i)
                            pack("<Q",data,addr+808+i*8,child)
                        if i==n: break
                        k=len(products)
                        size=[-765432,345678,7,0,23,112233,-1,1,-34000][(k+shift)%9]
                        mode=int((k+shift)%7==3)
                        idx=9999 if mode else k%2
                        tier=50+k%2
                        pack("<Q",data,addr+712+i*8,10000*(k+1)+idx)
                        pack("<IIqq",data,addr+i*64,mode,0,L-1,size)
                        pack("<I",data,addr+i*64+56,tier)
                        products.append((0 if mode else size*(2000000 if idx else 1),4 if tier==50 else 8))
                    return addr
                root=build(depth,0,0)
                for count in sorted({0,1,len(products)//2,len(products)}):
                    pack("<4Q",data,8704,L,root,depth,count)
                    yield asset,g,data.copy(),expected(balance,products[:count])
                for offset,value in [(8728,len(products)+1),(8720,64),(root+802,12)]+(
                    [(root+808,0),(root+928+704,root+8),(root+928+800,1)] if depth else []):
                    bad=data.copy()
                    pack("<Q",bad,offset,value)
                    yield asset,g,bad,"CrossTree"
if __name__=="__main__":
    a,b=0x37c5ba0,0x37c5dc4
    h.inspect_target([(a,b,"a8f804b3b9d3327e1aaf492c36d4462e709ef802ad47ad9bf58dbb921ff3207e",0x37c5d75),
                      (0x3beb980,0x3bebd62,"dc0fa79ea0f26ce952051901ca3051f87e43242681eaaaf550c585d2c6eaf7ad",0x3bebb05)])
    for start,end in [(a,b),(0x3beb980,0x3bebd62)]:
        line,=[l for l in h.run("readelf","-wf",h.target).splitlines() if f"pc={start:016x}..{end:016x}" in l]
        print(line)
    h.compare(list(cases()))
