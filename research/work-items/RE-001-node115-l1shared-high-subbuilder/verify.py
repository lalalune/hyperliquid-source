"""Node #115 SubBuilder Debug and the uncredited OrderBuilderInfo counterexample."""
import importlib.util
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location(
    "rates", HERE.parent / "RE-001-node115-l1shared-high-rates/verify.py")
rates = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(rates)
from byte_progress import compare, digest, require

EXPECTED_OFFLINE_LOG_EXACT = ['+ python3 -B research/work-items/RE-001-node115-l1shared-high-subbuilder/verify.py', 'RE-001-node115-l1shared-high-subbuilder a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 rustc 1.95.0 (59807616e 2026-04-14)', 'rustc +1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes -Clto=thin -Csave-temps --crate-type=rlib address.rs', 'rustc +1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes -Clto=thin -Csave-temps -Clink-arg=-Wl,--emit-relocs --extern address=libaddress.rlib probe.rs', 'two builds agree 719df56c71a4b9e91af4e05fb6fa45cd7d4a996d11da9bf4d0f8d0463f352624 rejected 151', "0x5941770 {'bytes': 221, 'raw_equal_bytes': 192, 'relocation_bytes': 32, 'non_relocation_bytes': 189, 'equal_non_relocation_bytes': 189, 'raw_equal': False, 'relocation_qualified': True, 'raw_difference_offsets': [34, 35, 36, 37, 63, 64, 65, 66, 70, 71, 72, 77, 78, 79, 103, 104, 105, 106, 110, 111, 112, 176, 177, 178, 179, 197, 198, 199, 200], 'non_relocation_difference_offsets': []}", 'user 0x4301aa0 56', 'address 0x150d0c0 39', 'bytes 0x5bb78a0 46', 'borrow 0x5bb77d0 5', 'hex 0x5bb7fe0 920', 'digit 0x5bb92e0 84', 'write 0x1680500 448', 'share 0x53d4ce0 264', 'number 0x5615db0 397', 'field 0x167d950 354', 'write_str 0x1686bd0 626', 'write_char 0x1686b70 91', 'write_fmt 0x168aa10 11', '+ python3 -B -O -m unittest -v tests/test_l1_shared_high_subbuilder_115.py', 'test_endpoints (tests.test_l1_shared_high_subbuilder_115.SubBuilderFormatter.test_endpoints) ... ok', 'test_outer (tests.test_l1_shared_high_subbuilder_115.SubBuilderFormatter.test_outer) ... ok', 'test_outer_match_is_insufficient (tests.test_l1_shared_high_subbuilder_115.SubBuilderFormatter.test_outer_match_is_insufficient) ... ok', '', '----------------------------------------------------------------------', 'Ran 3 tests in 0.555s', '', 'OK']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')


tag3 = rates.tag3
START = 0x5941770
LIB = rates.COMMAND[:7]+["--crate-type=rlib", "address.rs"]
BIN = rates.COMMAND[:-1]+["--extern", "address=libaddress.rlib", "probe.rs"]
REF = "<&T as core::fmt::Debug>::fmt"
HEX = "<&T as core::fmt::LowerHex>::fmt"
METHODS = {
    "user": (0x4301aa0, 68, "<probe::User as core::fmt::Debug>::fmt"),
    "address": (0x150d0c0, 51, "<address::Address as core::fmt::Display>::fmt"),
    "bytes": (0x5bb78a0, 58, "<address::Bytes as core::fmt::Display>::fmt"),
    "borrow": (0x5bb77d0, 9, HEX),
    "hex": (0x5bb7fe0, 1088, "<address::Bytes as core::fmt::LowerHex>::fmt"),
    "digit": (0x5bb92e0, 96, HEX),
    "write": (0x1680500, 448, "core::fmt::write"),
    "share": (0x53d4ce0, 296, REF),
    "number": (0x5615db0, 421, REF),
    "field": (0x167d950, 390, "<core::fmt::builders::DebugStruct>::field"),
}
for va, size, method in rates.PAD:
    METHODS[method] = va, size, "<core::fmt::builders::PadAdapter as core::fmt::Write>::"+method

# Offset, instruction prefix, node destination, role, optional mov edx offset.
OUTER = [(34,"488d35",0x9381ff,b"SubBuilder",38),
         (63,"488d35",0x937b8a,b"builder",86),
         (70,"4c8d05",0x64b11a8,("user",20,1),None),
         (77,"4c8b3d",0x64dfad0,"field",None),
         (103,"488d35",0x938517,b"share",119),
         (110,"4c8d05",0x64b6b00,("share",8,8),None),
         (176,"488d35",0x46e92e,b" }",180),
         (197,"488d35",0x46e84c,b"}",201)]
WRITE = ("ff15",0x64df6f0,"write",None)
SPECS = {
    "outer": OUTER,
    "user": [(31,"488b05",0x64e0ae0,"address",None),
             (50,"488d15",0x438f6b,b"\x05User(\xc0\x01)\0",None), (59,*WRITE)],
    "address": [(12,"488b05",0x64e0b78,"bytes",None),
                (31,"488d15",0x43b857,b"\xc0\0",None), (42,*WRITE)],
    "bytes": [(19,"488d05",0x5bb77d0,"borrow",None),
              (38,"488d15",0x9400d5,b"\xc1 \0\x80\x60\0",None), (49,*WRITE)],
    "borrow": [(5,"ff25",0x64ec1a8,"hex",None)],
}


def check(image, pc, body, rows, specs, endpoints, linked):
    require(len(rows) == len(specs), "field count")
    destinations = []
    for r, (off, op, va, role, length) in zip(rows, specs):
        got = op in ("4c8b3d","488b05","ff15","ff25")
        require((r["offset"],r["kind"]) == (off,9 if got else 2), "kind or offset")
        dest = tag3.decode(body, pc, off, op)
        if linked:
            if got:
                require(r["addend"] == -4 and r["symbol_va"] == endpoints[role], "GOT symbol")
            else:
                require(dest == r["symbol_va"]+r["addend"]+4, "ELF relocation")
        else:
            require(dest == va, "target reference")
        if got:
            require(image.relative[dest] == endpoints[role], "GOT callback")
        elif isinstance(role, tuple):
            name, size, align = role
            require(image.read(".data.rel.ro",dest,24) == struct.pack("<QQQ",0,size,align),
                    "vtable header")
            require(image.relative[dest+24] == endpoints[name], "vtable callback")
        elif isinstance(role, bytes):
            require(image.read(".rodata",dest,len(role)) == role, "literal")
            if length is not None:
                require(body[length:length+5] == b"\xba"+struct.pack("<I",len(role)), "length")
        else:
            require(dest == endpoints[role], "callback")
        destinations.append(dest)
    return destinations


def order_control(node, elf):
    start, pc = 0x5940be0, elf.symbol(REF,253)
    rows = elf.fields(pc,253)
    left, right = elf.function(pc,253), node.function(start,253)
    result = compare(left,right,rows)
    require(result["relocation_qualified"], "control no longer matches outer body")
    r, = [r for r in rows if r["offset"] == 141]
    table = tag3.decode(left,pc,141,"4c8d05")
    require(r["kind"] == 2 and table == r["symbol_va"]+r["addend"]+4, "control table")
    other = tag3.decode(right,start,141,"4c8d05")
    a,b = elf.relative[table+24],node.relative[other+24]
    require(other == 0x64b6c60 and b == 0x5b08c30, "vector callback")
    sizes = [elf.ends[a]-a,node.ends[b]-b]
    require(sizes == [514,205], "control mismatch disappeared")
    return dict(comparison=result, linked_callback=a, target_callback=b, sizes=sizes)


def specs_for(record):
    rows = record["witnesses"]["hex"]["fields"]
    require(len(rows) == 42, "hex field count")
    entries = [(32,"488d35",0x9400ac,b"0x",36),(78,"4c8d2d",0x5bb92e0,"digit",None)]
    for template, call in zip(rows[2::2],rows[3::2]):
        entries.append((template["offset"],"488d15",0x459170,b"\xc3 \0\0i\x02\0\0",None))
        entries.append((call["offset"],*WRITE))
    return dict(SPECS,hex=entries)


def inspect(image, record, linked):
    key = "linked" if linked else "target"
    dest = {k:v[key] for k,v in record["witnesses"].items()}
    dest["outer"] = record["linked_start"] if linked else START
    refs = {}
    for name,specs in specs_for(record).items():
        pc = dest[name]
        rows = (record["linked_fields"] if name == "outer"
                else record["witnesses"][name]["fields"])
        refs[name] = check(image,pc,image.function(pc,image.ends[pc]-pc),rows,specs,dest,linked)
    pc = dest["share"]
    refs["share"] = rates.resolve(image,pc,image.function(pc,296),
        record["witnesses"]["share"]["fields"],"Decibps",dest["number"],
        [dest[k] for _,_,k in rates.PAD],linked)
    return refs


def build(node):
    with tempfile.TemporaryDirectory() as d:
        path = Path(d)/"probe"
        for name in ("probe.rs","address.rs"):
            shutil.copyfile(HERE/name,Path(d)/name)
        for command in [LIB,BIN]:
            subprocess.run(command,cwd=d,check=True)
        elf = tag3.Image(path)
        pc = elf.symbol(REF,221)
        sym, = [l.split()[-1] for l in subprocess.check_output(["nm","-S",path],text=True)
                .splitlines() if l.startswith(f"{pc:016x} ")]
        source,fields = rates.unlinked(Path(d),{pc:sym})[pc]
    witnesses = {k:rates.witness(node,elf,va,elf.symbol(sym,size),size)
                 for k,(va,size,sym) in METHODS.items()}
    linked,target = elf.function(pc,221),node.function(START,221)
    rel = elf.fields(pc,221)
    require([(r["offset"],r["kind"]) for r in fields] ==
            [(r["offset"],r["kind"]) for r in rel], "object fields")
    require(all(source[o:o+4] == bytes(4) for o,*_ in OUTER), "object displacements")
    require(compare(source,linked,fields)["relocation_qualified"], "link changed code")
    result = compare(source,target,fields)
    require(result["relocation_qualified"], "outer mismatch")
    record = dict(target_sha256=tag3.SHA,start=START,end=START+221,comparison=result,
                  target_body_sha256=digest(target),source_body_sha256=digest(source),
                  relocations=fields,linked_fields=rel,linked_start=pc,linked_hex=linked.hex(),
                  witnesses=witnesses,rejected_order=order_control(node,elf))
    record["linked_refs"] = inspect(elf,record,True)
    record["target_refs"] = inspect(node,record,False)
    return source,record


def controls(node, record):
    count = 0
    dest = {k:v["target"] for k,v in record["witnesses"].items()}
    for name,specs in specs_for(record).items():
        pc = START if name == "outer" else dest[name]
        rows = (record["linked_fields"] if name == "outer"
                else record["witnesses"][name]["fields"])
        body = node.function(pc,node.ends[pc]-pc)
        for i,(off,_,_,role,_) in enumerate(specs):
            corrupt = bytearray(body)
            corrupt[off] ^= 1
            wrong = [dict(x,kind=2 if x["kind"] == 9 else 9) if i == j else x
                     for j,x in enumerate(rows)]
            cases = [(corrupt,rows,dest),(body,wrong,dest)]
            if not isinstance(role,bytes):
                method = role[0] if isinstance(role,tuple) else role
                cases.append((body,rows,dict(dest,**{method:dest[method]+1})))
            for code,fields,endpoints in cases:
                try:
                    check(node,pc,code,fields,specs,endpoints,False)
                except ValueError:
                    count += 1
                else:
                    raise ValueError("mutation survived")
    return count


if __name__ == "__main__":
    rust = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    require(rust == "rustc 1.95.0 (59807616e 2026-04-14)", rust)
    print(HERE.name, tag3.SHA, rust)
    for cmd in (LIB,BIN):
        print(" ".join(cmd))
    node = tag3.Image(tag3.NODE, True)
    a, b = build(node), build(node)
    require(a == b, "two-build drift")
    body, data = a
    data["rejected"] = controls(node, data)
    print("two builds agree", digest(body), "rejected", data["rejected"])
    print(hex(START), data["comparison"])
    for name, row in data["witnesses"].items():
        print(name, hex(row["target"]), row["comparison"]["equal_non_relocation_bytes"])
    for filename, payload in [("records.json", (json.dumps(data, indent=2)+"\n").encode()),
                              ("body.bin", body)]:
        path = HERE / filename
        if sys.argv[1:] == ["--write"]:
            path.write_bytes(payload)
        else:
            require(path.read_bytes() == payload, filename + " drift")
