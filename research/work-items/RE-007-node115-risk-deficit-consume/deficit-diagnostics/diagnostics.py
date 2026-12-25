"""Static error path and panic location in linked deficit builds. MIT."""
import json
import sys
from pathlib import Path

root = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(root/"deficit-growth"))
from growth import images, relative, body, checked, require, previous, v


def run():
    src,dst,names = images()
    records = relative(src),relative(dst),{}
    rows = {}
    rows["capacity"] = body(src,dst,names,0x2ed80,0x141e280,"capacity_overflow",
        [("panic_fmt",0x64df6b8,0x1680e80)],records,
        [(7,0xfa10,0x456d73),(14,0xcfbb0,0x63f3cf0)])
    rows["allocation"] = body(src,dst,names,0x2ed51,0x141e251,"handle_alloc_error",
        [("rust_alloc_error_handler",0x64df6a8,0x5c827a0)],records)
    for name,sec,a,b,size in [
        ("message",".rodata",0xfa10,0x456d73,17),
        ("location",".data.rel.ro",0xcfbb0,0x63f3cf0,24),
        ("file",".rodata",0xee67,0x44a7ae,80)]:
        x,y = src.read(sec,a,size),dst.read(sec,b,size)
        rows[name] = dict(source_va=hex(a),target_va=hex(b),record=checked(x,y,[]))
    (u,x),(w,y) = records[0][0xcfbb0],records[1][0x63f3cf0]
    records[2]["0x63f3cf0"] = dict(source_va=hex(u),target_va=hex(w),
        record=checked(x,y,[(0,0xcfbb0,0x63f3cf0),(16,0xee67,0x44a7ae)]))

    for label,a,b,symbol,key,slot,callee in [
        ("format",0x31010,0x1680e80,"panic_fmt","rust_begin_unwind",0x64e1f30,0x5c826c0),
        ("handler",0x650e0,0x5c827a0,"rust_alloc_error_handler","rust_oom",0x64ec700,0x5c9af00),
        ("unwind",0x65000,0x5c826c0,"rust_begin_unwind","panic_handler0",0x64ec5d8,0x5c78380),
        ("oom",0x75750,0x5c9af00,"rust_oom","rust_oom0",0x64ec5d0,0x5c78370),
        ("short_oom",0x5c160,0x5c78370,"backtrace","rust_oom0",0x5c81140,0x5c81140),
        ("short_panic",0x5c170,0x5c78380,"backtrace","panic_handler0",0x5c812d0,0x5c812d0)]:
        rows[label] = body(src,dst,names,a,b,symbol,[(key,slot,callee)],records)
    require(dst.read(".rodata",0x456d73,17)==b"capacity overflow","message")
    require(dst.read(".text",0x141e292,5)==bytes.fromhex("be23000000"),"tagged length")
    require(dst.read(".data.rel.ro",0x63f3cf0,24)==
            bytes.fromhex("000000000000000050000000000000001c00000005000000"),"location")
    return dict(target=v.SHA,elf=previous["elf"],rows=rows,relative=records[2])


if __name__ == "__main__":
    print(json.dumps(run(),sort_keys=True,indent=2))
