"""Route synthetic snapshots from the position input to the price output."""
import itertools
import pathlib
import struct
import sys

here = pathlib.Path(__file__).resolve().parent
sys.path.insert(0,str(here.parent/"position-store-ring"))
import compare as harness
harness.here = here
pack = struct.pack_into


def cases():
    for route,mode,asset,defect in itertools.product(range(3),[0,1,2,2**32-1],
            [0,1,10000,10001,20000],["ok","flat","short","missing","divisor","key"]):
        data = bytearray(13000)
        pack("<IIQQ",data,0,mode,int(defect!="divisor"),10,int(defect!="flat"))
        pack("<I",data,56,51 if defect=="key" else 50)
        pack("<4Q",data,64,96,5504,5904,128)
        pack("<QQ",data,96,int(route==1),256 if route==2 else 0)
        data[128:148]=bytes([42])*20
        pack("<QQ",data,256+0x1338,6400,2)
        for i,addr in enumerate([5504,5904,6400,7696]):
            storage=9200+512*i
            pack("<QQ",data,addr+8,storage,2)
            pack("<4Q",data,addr+48,1,storage+256,0,1)
            pack("<Q",data,addr+80,max(0,i-2))
            pack("<QQ",data,addr+336,12999 if defect=="short" else storage+64,
                 0 if defect=="missing" else 2)
            for j in range(2):
                pack("<Q",data,storage+96+96*j,2000000+i*100000+j)
            pack("<I",data,storage+256,50)
            pack("<4Q",data,storage+288,1,storage+336,0,1)
            data[storage+368]=i+1
        group,index=divmod(asset,10000)
        enabled=route==2
        zero=enabled and mode==0
        prefix="z-" if zero else "-"
        if defect=="flat": want="-flat"
        elif enabled and group>=2: want=prefix+"GroupIndex"
        elif defect=="short": want=prefix+"ContextSnapshot"
        elif defect=="missing": want=prefix+"MarkIndex"
        elif defect=="divisor": want=prefix+"ZeroDivisor"
        elif enabled and defect=="key": want=prefix+"Selection(Diagnostic)"
        else:
            selected=route+group if enabled else route
            p=2000000+100000*selected+index
            balance=p+10 if mode==1 else p
            margin=price=0
            if enabled:
                prefix=str([6400,7696][group])+" "+prefix
                divisor=2*(selected+1)
                margin=p//divisor
                top=(margin+(150000 if zero else -100000)-p)/1000000
                price=struct.unpack("<Q",struct.pack("<d",top/(1/divisor-1)))[0]
            want=f"{prefix}{p} {balance} {margin} {price}"
        yield asset,3,data,want


if __name__=="__main__":
    harness.inspect_target([
        (0x2c7fd80,0x2c801d5,"247762fe13ebb9751cdc8da14f19fded2800336eb1927ff5c519cb2f8f59ea8e",0x2c7fe8d),
        (0x2f063f0,0x2f06439,"772501b437c5a3dcb06cf4c63fe43f510590589b859286e9f44c7b8e636b731a",0x2f06428),
        (0x2f065d6,0x2f06693,"6a85146d3ca5a5e3076b951c06c9d63d95190381548cdcc6679dc639bf54dd9c",0x2f06639)])
    harness.compare(list(cases()))
