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


# Slices the main window hands out. The key build stores the
# pointer after the varint prefix at +0x8 (0x5eab118), so the
# -0x150 slice is the bare user key for the product-2 check and the
# bucket projection; arm 1 then overwrites -0x150 with {value
# pointer, reported length} (0x5f0fd08 / 0x5f0fd16), which is what
# the fold's fourth hash and the resolve's second slice read.
def arm1_slices(direct, reported, value=b"xyz"):
    seen = {"hash": []}
    def hash64(data, seed):
        seen["hash"].append((bytes(data), seed))
        return 0
    def check_a10(payload, key_slice):
        seen["check"] = key_slice
        return True
    def bucket_for(key_slice):
        seen["bucket"] = key_slice
        return {"rc": 0, "locked": False}
    m.record_write(
        bytearray(16), {"width": 8, "a10_capacity": 2}, b"ab", 5, b"opt",
        direct,
        {"find_a50": lambda b: found_rec(value=value),
         "check_a10": check_a10, "bucket_for": bucket_for,
         "dispatch": lambda *a: (1, reported, b""),
         "insert": lambda a: bytes(16), "once": lambda: None},
        hash64=hash64)
    return seen
_s = arm1_slices(9, 2)
ck("product-2 check reads the bare user key", _s["check"] == b"ab")
ck("bucket projection reads the bare user key", _s["bucket"] == b"ab")
ck("arm-1 fold hashes the stored value",
   _s["hash"][:4] == [((5).to_bytes(8, "little"), m.SEED_SHIFTED_TRAILER),
                      ((7).to_bytes(8, "little"), m.SEED_SHIFTED_TRAILER),
                      (b"opt", m.SEED_VALUE), (b"xy", m.SEED_VALUE)])
_s = arm1_slices(None, 2)
ck("arm-1 null-direct resolve hashes the stored value",
   _s["hash"][:2] == [(b"ab", m.SEED_KEY), (b"xy", m.SEED_VALUE)])
# A shorter length varint moves the value (0x5f1005e memcpy); the
# slice follows the moved bytes (0x5f10063).
_s = arm1_slices(None, 3, value=b"q" * 200)
ck("arm-1 resolve follows the moved value",
   _s["hash"][1] == (b"qqq", m.SEED_VALUE))
# 0x5eab0e2 (second), 0x5f0fb0e (find_a50), 0x5f0fcc9/0x5f0ff43 (stats): zero qwords are null
for _z in (0, 1 << 64):
    ck(f"build_internal_key zero second qword {_z!r} == b''",
       m.build_internal_key(b"ab", 5, second=_z) == m.build_internal_key(b"ab", 5, second=b""))
    _out_nf = bytearray(16)
    _st_nf, _ev_nf = m.record_write(
        _out_nf, {"width": 8, "a10_capacity": 0}, b"ab", 5, b"opt", None,
        {"find_a50": lambda s, _z=_z: _z, "check_a10": lambda a, b: True,
         "bucket_for": lambda k: {"rc": 0, "locked": False},
         "dispatch": lambda v, l, o, d: (0, 0, b""),
         "insert": lambda a: bytes(16), "once": lambda: None, "stats": _z})
    ck(f"find_a50 zero qword {_z!r} -> not_found",
       _st_nf == "not_found" and _out_nf[0] == m.STATUS_NOT_FOUND)
    _rec_raw = (m.encode_varint32(10) + b"ab" + ((7 << 8) | m.TYPE_VALUE).to_bytes(8, "little")
                + m.encode_varint32(2) + b"xy")
    _out_s2 = bytearray(16)
    _st_s2, _ev_s2 = m.record_write(
        _out_s2, {"width": 8, "a10_capacity": 0}, b"ab", 5, b"opt", None,
        {"find_a50": lambda s: _rec_raw, "check_a10": lambda a, b: True,
         "bucket_for": lambda k: {"rc": 0, "locked": False},
         "dispatch": lambda v, l, o, d: (2, 2, b"xy"),
         "insert": lambda a: bytes(16), "once": lambda: None, "stats": _z})
    ck(f"stats zero qword {_z!r} skipped on arm 2",
       _st_s2 == "ok" and "stats:0x25" not in _ev_s2)
ck("bool False is not a null pointer qword", not m._is_null_qword(False))
assert ok == n, f"{ok}/{n} checks pass"
print(f"{ok} checks pass")
