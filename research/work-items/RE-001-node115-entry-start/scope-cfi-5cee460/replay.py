"""Resolve the joint adapter's four unwind paths through the ELF search table."""
import contextlib
import hashlib
import io
import json
from pathlib import Path
import re
import runpy
import struct

prior = Path(__file__).resolve().parent.parent / "scope-joint-5cf1a20"
with contextlib.redirect_stdout(io.StringIO()) as out:
    joint = runpy.run_path(str(prior / "replay.py"))
if not (out.getvalue().encode() == (prior / "offline.txt").read_bytes()):
    raise AssertionError()
obj, h = joint["obj"], joint["h"]
print("RE-001 #115",h["digest"],"joint log",hashlib.sha256(out.getvalue().encode()).hexdigest())
target, window, controls = h["target"], h["window"], h["controls"]
eh = obj.get_section_by_name(".eh_frame")
base = target.get_section_by_name(".eh_frame")["sh_addr"]
hdr = target.get_section_by_name(".eh_frame_hdr")
start = hdr["sh_addr"]
buf = hdr.data()
if not (buf[:4] == bytes.fromhex("011b033b")):
    raise AssertionError()
delta,count = struct.unpack_from("<iI",buf,4)
if not (start+4+delta == base and len(buf) == 12+8*count):
    raise AssertionError()
print("header",hex(start),buf[:12].hex(),count,"frame",hex(base))

def lookup(pc):
    matches = [(12+8*i,start+y) for i,(x,y) in enumerate(struct.iter_unpack("<ii",buf[12:]))
               if start+x == pc]
    (offset,addr), = matches
    print("entry",hex(start+offset),buf[offset:offset+8].hex(),hex(pc),hex(addr))
    return addr

def record(off):
    n, = struct.unpack_from("<I",eh.data(),off)
    return eh.data()[off:off+4+n]

def compare(raw,addr,fields):
    placed = bytearray(raw)
    for pos,diff in fields:
        struct.pack_into("<i",placed,pos,diff)
    expected = window(addr,len(raw))
    print(hex(addr),raw.hex(),expected.hex())
    controls(placed,expected)
    print("raw",sum(a==b for a,b in zip(raw,expected)),"placed",len(raw))
    return placed

refs = list(joint["refs"](eh))
def location(name):
    (off,k,_,add,sub), = [r for r in refs if r[2] == name]
    if not ((k,add) == (2,0)):
        raise AssertionError()
    print(hex(off),name,"PC32 +0")
    return off,sub

person,ptr = location("DW.ref.rust_eh_personality")
(off,k,name,add,_), = joint["refs"](ptr)
if not ((off,k,name,add) == (0,1,"rust_eh_personality",0)):
    raise AssertionError()
slot = 0x64efa28
controls(ptr.data(),window(slot,8))
h["slot"](slot,0x5cad7b0)
index = h["catalogue"].index(b'{"id":"node115-std-5cad7b0"')
row,_ = json.JSONDecoder().raw_decode(h["catalogue"][index:index+4096].decode())
if not (row["raw_equal"] and (row["start"],row["end"]) == (0x5cad7b0,0x5cadd4f)):
    raise AssertionError()
if not (row["target_body_sha256"] == hashlib.sha256(window(row["start"],1439)).hexdigest()):
    raise AssertionError()
print(row["id"],row["label"],row["target_body_sha256"])
if not (lookup(row["start"]) == base+0x726ce4):
    raise AssertionError()
if not (re.search(r"^00726ce4 .* FDE cie=0039672c pc=0000000005cad7b0\.\.0000000005cadd4f$",h["frames"],re.M)):
    raise AssertionError()
cie = person-19
shared = base+0x39672c
common = record(cie)
if not (len(common)==32 and common[9:14]==b"zPLR\0" and common[18]==0x9b):
    raise AssertionError()
compare(common,shared,[(19,slot-shared-19)])
for key,pc,lsda in [("pointer",0x5cee460,0x403d18),("value",0x5cf1a20,0x404048),
                    ("character",0x5cf17c0,0x404034),("string",0x5cf3090,0x4042ec)]:
    sec = joint[key]
    field,_ = location(sec.name)
    off = field-8
    lsfield,table = location(".gcc_except_table"+sec.name[5:])
    if not (lsfield==off+17):
        raise AssertionError()
    raw = record(off)
    back,zero,extent,aug,blank = struct.unpack_from("<IIIBI",raw,4)
    if not ((off+4-back,zero,extent,aug,blank)==(cie,0,len(sec.data()),4,0)):
        raise AssertionError()
    addr = lookup(pc)
    placed = compare(raw,addr,[(4,addr+4-shared),(8,pc-addr-8),(17,lsda-addr-17)])
    if not (placed[21:]==raw[21:]):
        raise AssertionError()
    controls(table.data(),window(lsda,len(table.data())))
    wrong = placed.copy()
    other = {0x403d18:0x404048,0x404048:0x403d18,0x404034:0x4042ec,0x4042ec:0x404034}[lsda]
    struct.pack_into("<i",wrong,17,other-addr-17)
    if not (wrong != window(addr,len(raw))):
        raise AssertionError()
    print("LSDA",hex(lsda),table.data().hex(),"swap rejected")
