import struct
B=open(__import__('pathlib').Path(__file__).resolve().parents[4]/'artifacts/node/115/hl-node','rb').read()
_o,=struct.unpack_from('<Q',B,40); _s,_n,_i=struct.unpack_from('<HHH',B,58)
_R=[struct.unpack_from('<IIQQQQIIQQ',B,_o+_s*i) for i in range(_n)]
def offset(va):
    for r in _R:
        if r[2]&2 and r[1]!=8 and r[3]<=va<r[3]+r[5]: return va-r[3]+r[4]
