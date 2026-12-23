"""Tests for the node #115 record-write model (tools/record_write_115.py).

Pins the shared epilogue: every post-lock path (honest returns,
refusals, callee failures) unlocks the bucket and releases exactly
once, and the dispatch result / insert status / tag / direct
operands are read exactly (no bool/float/str aliasing, no short
status shrinking the output). Each check counts; the run prints
"<n> checks pass" on success.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import record_write_115 as m
def found_rec(payload=b"ab", value=b"xyz", tbyte=1):
    trailer=((7<<8)|tbyte).to_bytes(8,"little")
    return m.encode_varint32(len(payload)+8)+payload+trailer+m.encode_varint32(len(value))+value
def run(dispatch=lambda *a:(0,3,b""), insert=lambda a: bytes(16), direct=None, tag=5, found="def", check=True, key=b"ab", once=lambda:None):
    bucket={"rc":0,"locked":False}; rel=[]; out=bytearray(b"\xAA"*16)
    virt={"find_a50":lambda b:(found_rec() if found=="def" else found), "check_a10":lambda p,s:check,
          "bucket_for":lambda s:bucket, "dispatch":dispatch, "insert":insert,
          "once":once, "release_a50":lambda:rel.append(1)}
    try:
        r=m.record_write(out,{"width":8,"a10_capacity":2},key,tag,b"opt",direct,virt,hash64=lambda d,s:0)
        return ("ret",r,bucket["locked"],len(rel),len(out),bytes(out))
    except Exception as e:
        return ("raise",type(e).__name__,bucket["locked"],len(rel),len(out))
n=0; ok=0
def ck(name, cond):
    global n,ok; n+=1; ok+=bool(cond); print(("PASS" if cond else "FAIL"),name)
r=run(); ck("code0 ok unlocked once-release", r[0]=="ret" and r[1][0]=="ok" and r[2]==False and r[3]==1 and r[1][1].count("unlock")==1)
r=run(found=None); ck("find None not_found", r[1][0]=="not_found" and r[3]==1)
r=run(check=False); ck("check_a10 false not_found", r[1][0]=="not_found")
r=run(found=found_rec(tbyte=2)); ck("bad trailer byte not_found", r[1][0]=="not_found")
r=run(dispatch=lambda *a:(7,3,b"")); ck("unknown code7 not_found unlocked", r[1][0]=="not_found" and r[2]==False and r[1][1].count("unlock")==1)
r=run(dispatch=lambda *a:(2,3,b"zz")); ck("code2 insert ok", r[1][0]=="ok" and "insert" in r[1][1])
r=run(dispatch=lambda *a:(2,3,b"zz"), insert=lambda a: bytes([13])+bytes(15)); ck("code2 try_again", r[1][0]=="try_again")
r=run(dispatch=lambda *a:(1,3,b"")); ck("code1 directNone ok", r[1][0]=="ok" and "resolve:fold" in r[1][1])
r=run(dispatch=lambda *a:(1,3,b""), direct=9); ck("code1 direct validate runs", r[1][0] in ("ok","corruption") and r[2]==False)
r=run(key=b"x"*300); ck("heap key freed event", "key_buffer_freed" in r[1][1])
def boom(*a): raise RuntimeError("x")
r=run(dispatch=boom); ck("dispatch raises: unlocked+released", r[0]=="raise" and r[2]==False and r[3]==1)
r=run(dispatch=lambda *a:(True,3,b"")); ck("bool code refused unlocked", r[0]=="raise" and r[1]=="ValueError" and r[2]==False)
r=run(dispatch=lambda *a:(1.0,3,b"")); ck("float code refused", r[1]=="ValueError")
r=run(dispatch=lambda *a:("1",3,b"")); ck("str code ValueError not TypeError", r[1]=="ValueError")
r=run(dispatch=lambda *a:(1,-1,b"")); ck("neg reported_len refused", r[1]=="ValueError")
r=run(dispatch=lambda *a:(2,3,b"zz"), insert="nope"); ck("noncallable insert refused pre-lock", r[1]=="ValueError" and r[2]==False)
r=run(dispatch=lambda *a:(2,3,b"zz"), insert=lambda a: b"\x00"*5); ck("short insert status refused, out len 16", r[1]=="ValueError" and r[4]==16 and r[2]==False)
r=run(tag=True); ck("bool tag refused", r[1]=="ValueError")
r=run(tag=-1, dispatch=lambda *a:(1,3,b""), direct=9); ck("neg tag completes arm1", r[0]=="ret" and r[2]==False)
r=run(direct=True); ck("bool direct refused", r[1]=="ValueError")
r=run(dispatch=lambda *a:[0,3,b""]); ck("list dispatch result refused", r[1]=="ValueError")
# Wide-format memoryview key/second: len() counts elements,
# bytes() spells more bytes, so the built key was sized short.
for _kw in ({"key": memoryview(b"abcd").cast("H")},
            {"key": b"ab", "second": memoryview(b"abcd").cast("H")}):
    try:
        m.build_internal_key(_kw["key"], 5, _kw.get("second", b""))
        ck("wide-format view refused %r" % (_kw,), False)
    except ValueError:
        ck("wide-format view refused %r" % (_kw,), True)
ck("byte view key still builds",
   m.build_internal_key(memoryview(b"ab"), 5)["total"] == 11)
assert ok == n, f"{ok}/{n} checks pass"
print(f"{ok} checks pass")

# Tampered pinned constants: MASK32=0 encoded 300 as b"\x00";
# TRAILER_TYPE=0 built a trailer with type byte 0; a deleted
# MASK64 crashed resolve_value raw. The decoder null arm reads
# no mask and stays unread.
_saved2015 = (m.MASK32, m.MASK64, m.TRAILER_TYPE, m.INLINE_LIMIT)
try:
    m.MASK32 = 0
    try:
        m.encode_varint32(300)
        ck("tampered MASK32 refused", False)
    except ValueError:
        ck("tampered MASK32 refused", True)
    m.MASK32 = _saved2015[0]
    m.TRAILER_TYPE = 0
    try:
        m.build_internal_key(b"ab", 5)
        ck("tampered TRAILER_TYPE refused", False)
    except ValueError:
        ck("tampered TRAILER_TYPE refused", True)
    m.TRAILER_TYPE = _saved2015[2]
    del m.MASK64
    try:
        m.resolve_value(9, b"", b"", 0, 0, 8, bytearray(8), None)
        ck("deleted MASK64 refused", False)
    except ValueError:
        ck("deleted MASK64 refused", True)
    ck("decode null arm unread mask", m.decode_varint32(b"", 0) is None)
finally:
    m.MASK32, m.MASK64, m.TRAILER_TYPE, m.INLINE_LIMIT = _saved2015
ck("varint intact", m.encode_varint32(300) == bytes([0xAC, 0x02]))
ck("key intact trailer",
   m.build_internal_key(b"ab", 5)["bytes"][-8:]
   == ((5 << 8) | 0x16).to_bytes(8, "little"))
assert ok == n, f"{ok}/{n} checks pass"
