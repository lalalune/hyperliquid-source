#!/usr/bin/env python3
"""Static Node115 flag/two-word evidence, never executes the capture."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
from elf_index import sections, unwind_index
from fde_extents import eh_frame_records

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-005-node115-rlp-flag-pair"
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
# Root and complete scalar helper are the reconstruction question.
# Four containing callers are context only, not additional implementation credit.
FUNCTIONS = (
 ("flag-pair",0x298f160,0x298f422,"d5718c7c8b9fca5b5da9b61642dafbf3ee92fc8f66e7f78f3152079b15d0dc36"),
 ("word256",0x2a00700,0x2a009a9,"5a0aa38c70cc676c16e85bb670f0a6d28e179e04c3c5e3e83b2562a02a15bc21"),
 ("caller-a",0x2986c90,0x2987130,"4dfb999efe71b512f0dcfe020102cd6ede6d8b6b066fcf943311a7420202d6d9"),
 ("caller-b",0x2987130,0x29875dc,"ecbf083f20ce7f42e3f71c5db7b98c3f98595e60cf99c0d4db1e342f6c8bbdd0"),
 ("caller-c",0x29875e0,0x29879f6,"43d7dcd661ef2bb3c582a8ce273291589e300d75860c878a3c82742ec3dcfa59"),
 ("caller-d",0x2987a00,0x2987e8e,"be331e1a57fdc0faf118b2c83d25cc15ae6315accf472b86daedc1e94bf1130b"),
)
CALLS = ((0x2986efd,0x298f160),(0x298737d,0x298f160),
         (0x29877f5,0x298f160),(0x2987c3d,0x298f160),
         (0x298f1c1,0x2a00700),(0x298f1e7,0x2a00700))
SLOTS = {0x64df508:(6,"memcpy",0),0x64df520:(8,None,0x1681da0),
         0x64df848:(8,None,0x1681e40)}

def _exact_int(value, label, maximum=(1 << 64) - 1, minimum=0):
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError("%s must be an exact integer in range" % label)
    return value


def _exact_data(data):
    if type(data) is not bytes:
        raise ValueError("data must be exact bytes")
    return data


def _exact_str(value, label):
    if type(value) is not str:
        raise ValueError("%s must be exact text" % label)
    return value


def _exact_bytes(value, label):
    if type(value) is not bytes:
        raise ValueError("%s must be exact bytes" % label)
    return value


def _exact_bool(value, label):
    if type(value) is not bool:
        raise ValueError("%s must be an exact bool" % label)
    return value


def _exact_float(value, label):
    if type(value) is not float:
        raise ValueError("%s must be an exact float" % label)
    return value


def _exact_list(value, label):
    if type(value) is not list:
        raise ValueError("%s must be an exact list" % label)
    return value


def _exact_tuple(value, label, length=None):
    if type(value) is not tuple or (length is not None and len(value) != length):
        raise ValueError("%s must be an exact tuple" % label)
    return value


def _exact_dict(value, label):
    if type(value) is not dict:
        raise ValueError("%s must be an exact dict" % label)
    return value


def _exact_set(value, label):
    if type(value) is not set:
        raise ValueError("%s must be an exact set" % label)
    return value


def _exact_hex_table(table, label):
    _exact_dict(table, label)
    if not table:
        raise ValueError("%s must be nonempty" % label)
    for va, expect in table.items():
        _exact_int(va, label + " address")
        if type(expect) is not str or not expect or len(expect) % 2:
            raise ValueError("%s values must be exact hex text" % label)
        bytes.fromhex(expect)
    return table


def _exact_int_table(table, label):
    _exact_dict(table, label)
    if not table:
        raise ValueError("%s must be nonempty" % label)
    for va, target in table.items():
        _exact_int(va, label + " address")
        _exact_int(target, label + " target")
    return table


def _exact_calls(calls, label="calls"):
    _exact_tuple(calls, label)
    if not calls:
        raise ValueError("%s must be nonempty" % label)
    for call in calls:
        _exact_tuple(call, label + " entry", 2)
        _exact_int(call[0], label + " address")
        _exact_int(call[1], label + " target")
    return calls


def _exact_references(references):
    _exact_tuple(references, "references")
    if not references:
        raise ValueError("references must be nonempty")
    for reference in references:
        _exact_tuple(reference, "reference", 4)
        va, prefix, length, target = reference
        _exact_int(va, "reference address")
        if type(prefix) is not bytes or not prefix:
            raise ValueError("reference prefix must be exact nonempty bytes")
        _exact_int(length, "reference length", 64)
        if length <= len(prefix):
            raise ValueError("reference length must exceed its prefix")
        _exact_int(target, "reference target")
    return references


def _exact_spans(spans, label="spans"):
    _exact_tuple(spans, label)
    if not spans:
        raise ValueError("%s must be nonempty" % label)
    for span in spans:
        _exact_tuple(span, label + " entry", 2)
        _exact_int(span[0], label + " start")
        _exact_int(span[1], label + " end")
        if span[1] <= span[0]:
            raise ValueError("%s must be nonempty ranges" % label)
    return spans


def _exact_fdes(fdes):
    _exact_list(fdes, "fdes")
    if not fdes:
        raise ValueError("fdes must be nonempty")
    starts = set()
    for fde in fdes:
        _exact_dict(fde, "fde")
        start = _exact_int(fde.get("start"), "fde start")
        end = _exact_int(fde.get("end"), "fde end")
        if end <= start or start in starts:
            raise ValueError("fde extents must be nonempty and unique")
        starts.add(start)
    return fdes


def _exact_result(value, label="result"):
    if type(value) is dict:
        for key, item in value.items():
            if type(key) is not str:
                raise ValueError("%s keys must be exact text" % label)
            _exact_result(item, label)
    elif type(value) is list:
        for item in value:
            _exact_result(item, label)
    elif type(value) not in (str, int, float, bool, type(None)):
        raise ValueError("%s values must be exact JSON values" % label)
    return value


def _exact_path(value, label):
    from pathlib import Path as _Path
    if type(value) not in (_Path, type(_Path())):
        raise ValueError("%s must be an exact Path" % label)
    return value


def _exact_path_or_text(value, label):
    if type(value) is str:
        return value
    return _exact_path(value, label)


def _exact_argv(argv):
    if argv is not None and (type(argv) is not list or any(
            type(arg) is not str for arg in argv)):
        raise ValueError("argv must be an exact list of exact text")
    return argv


def _exact_rel(rel, label="relocations"):
    _exact_dict(rel, label)
    for va, target in rel.items():
        _exact_int(va, label + " address")
        _exact_int(target, label + " target", (1 << 64) - 1, -(1 << 63))
    return rel



def _exact_value(value, label):
    if type(value) is dict:
        for key, item in value.items():
            if type(key) not in (str, int, bytes, tuple):
                raise ValueError("%s keys must be exact" % label)
            _exact_value(key, label)
            _exact_value(item, label)
    elif type(value) in (list, tuple, set, frozenset):
        for item in value:
            _exact_value(item, label)
    elif type(value) not in (str, bytes, int, float, bool, type(None)):
        raise ValueError("%s values must be exact" % label)
    return value


def _exact_data_mutable(data):
    if type(data) not in (bytes, bytearray):
        raise ValueError("data must be exact bytes or bytearray")
    return data


def _exact_sections(secs):
    _exact_list(secs, "sections")
    if not secs:
        raise ValueError("sections must be nonempty")
    for sec in secs:
        _exact_dict(sec, "section")
        if set(sec) != {"type", "flags", "address", "offset", "size", "name"}:
            raise ValueError("section keys must be exact")
        for field in ("type", "flags", "address", "offset", "size"):
            _exact_int(sec[field], "section " + field)
        _exact_str(sec["name"], "section name")
    return secs


def _exact_rows(rows, label="rows"):
    _exact_dict(rows, label)
    for va, row in rows.items():
        _exact_int(va, label + " address")
        _exact_tuple(row, label + " entry", 2)
        if type(row[0]) is not str or not row[0] or len(row[0]) % 2:
            raise ValueError("%s bytes must be exact hex text" % label)
        bytes.fromhex(row[0])
        _exact_str(row[1], label + " text")
    return rows


def _exact_range(entry, label):
    _exact_tuple(entry, label, 2)
    _exact_int(entry[0], label + " start")
    _exact_int(entry[1], label + " end")
    if entry[1] <= entry[0]:
        raise ValueError("%s end must exceed start" % label)
    return entry

def _exact_pinned(value, label, allow_bool=False, allow_float=False):
    if type(value) is dict:
        if not value:
            raise ValueError("%s must be nonempty" % label)
        for key, item in value.items():
            if type(key) not in (str, int, bytes, tuple, float, bool):
                raise ValueError("%s keys must be exact" % label)
            _exact_pinned(key, label, allow_bool, allow_float)
            _exact_pinned(item, label, allow_bool, allow_float)
    elif type(value) in (list, tuple, set, frozenset):
        if not value:
            raise ValueError("%s must be nonempty" % label)
        for item in value:
            _exact_pinned(item, label, allow_bool, allow_float)
    elif type(value) is bool:
        if not allow_bool:
            raise ValueError("%s values must not be bool" % label)
    elif type(value) is float:
        if not allow_float:
            raise ValueError("%s values must not be float" % label)
    elif type(value) is int:
        if not -(1 << 63) <= value <= (1 << 64):
            raise ValueError("%s values must be in range" % label)
    elif type(value) not in (str, bytes, type(None)):
        raise ValueError("%s values must be exact" % label)
    return value


def _exact_hex_text(value, label):
    _exact_str(value, label)
    if not value or len(value) % 2:
        raise ValueError("%s must be exact hex text" % label)
    bytes.fromhex(value)
    return value




def _exact_callable(value, label):
    if not callable(value):
        raise ValueError("%s must be callable" % label)
    return value


def _exact_out_int(value, label):
    _exact_list(value, label)
    if len(value) != 1:
        raise ValueError("%s must hold one value" % label)
    _exact_int(value[0], label + " value")
    return value


def _exact_out_result(value):
    _exact_list(value, "result")
    if len(value) != 1 or (value[0] is not None and type(value[0]) is not bytes):
        raise ValueError("result must hold exact bytes or None")
    return value


def _exact_out_fragment(value):
    if value is None:
        return value
    _exact_list(value, "fragment checksum")
    if len(value) != 1 or (value[0] is not None and type(value[0]) is not int):
        raise ValueError("fragment checksum must hold an exact integer or None")
    return value


def _exact_param(param):
    _exact_dict(param, "param")
    _exact_value(param, "param")
    return param


def _exact_case(case):
    _exact_dict(case, "case")
    for field in ("group", "scenario", "param", "expected"):
        _exact_str(case.get(field), "case " + field)
    if "id" in case:
        _exact_str(case["id"], "case id")
    return case


def _exact_script(script, label="script"):
    _exact_list(script, label)
    for entry in script:
        _exact_dict(entry, label + " entry")
        _exact_value(entry, label + " entry")
    return script


def _exact_secs(secs):
    _exact_list(secs, "sections")
    if not secs:
        raise ValueError("sections must be nonempty")
    for sec in secs:
        _exact_dict(sec, "section")
        for field in ("type", "address", "offset", "size"):
            _exact_int(sec.get(field), "section " + field)
        if "name" in sec:
            _exact_str(sec["name"], "section name")
        if "flags" in sec:
            _exact_int(sec["flags"], "section flags")
    return secs


def _exact_extents(extents, label="extents"):
    if type(extents) not in (list, set, tuple) or not extents:
        raise ValueError("%s must be an exact nonempty container" % label)
    for extent in extents:
        _exact_tuple(extent, label + " entry", 2)
        _exact_int(extent[0], label + " start")
        _exact_int(extent[1], label + " end")
        if extent[1] <= extent[0]:
            raise ValueError("%s must be nonempty ranges" % label)
    return extents


def _exact_roles(roles):
    _exact_list(roles, "roles")
    if not roles or any(type(role) is not str for role in roles):
        raise ValueError("roles must be exact text")
    return roles



def _exact_by_offset(by_offset):
    _exact_dict(by_offset, "relocations")
    for va, entry in by_offset.items():
        _exact_int(va, "relocation address")
        _exact_tuple(entry, "relocation entry", 2)
        _exact_str(entry[0], "relocation kind")
        if type(entry[1]) is int:
            _exact_int(entry[1], "relocation target", 1 << 64, -(1 << 63))
        else:
            _exact_str(entry[1], "relocation target")
    return by_offset


def _exact_targets(targets):
    if type(targets) not in (list, tuple, set) or not targets:
        raise ValueError("targets must be an exact nonempty container")
    for target in targets:
        _exact_int(target, "target")
    return targets


def _exact_handle(handle):
    _exact_dict(handle, "handle")
    if set(handle) != {"root", "height", "size"}:
        raise ValueError("handle keys must be exact")
    for field in ("root", "height", "size"):
        _exact_int(handle[field], "handle " + field)
    return handle


def _exact_pin_table(table, hex_text=False):
    _exact_dict(table, "pin table")
    for label, entry in table.items():
        _exact_str(label, "pin label")
        _exact_tuple(entry, "pin entry", 2)
        _exact_int(entry[0], "pin site")
        if hex_text:
            _exact_hex_text(entry[1], "pin bytes")
        elif type(entry[1]) is not bytes or not entry[1]:
            raise ValueError("pin bytes must be exact nonempty bytes")
    return table


def _exact_secs_map(secs):
    _exact_dict(secs, "sections")
    if not secs:
        raise ValueError("sections must be nonempty")
    for name, sec in secs.items():
        _exact_str(name, "section name")
        _exact_dict(sec, "section")
        if set(sec) != {"type", "flags", "address", "offset", "size", "name"}:
            raise ValueError("section keys must be exact")
        for field in ("type", "flags", "address", "offset", "size"):
            _exact_int(sec[field], "section " + field)
        _exact_str(sec["name"], "section name")
    return secs


def _exact_starts(starts, by_start):
    _exact_list(starts, "starts")
    if not starts:
        raise ValueError("starts must be nonempty")
    for start in starts:
        _exact_int(start, "start")
    _exact_dict(by_start, "bodies")
    for start, body in by_start.items():
        _exact_int(start, "body start")
        _exact_dict(body, "body")
        _exact_int(body.get("start"), "body start")
        _exact_int(body.get("end"), "body end")
        if body["end"] <= body["start"]:
            raise ValueError("body extents must be nonempty")
    return starts



def _exact_image_data(value, label="data"):
    if type(value) in (bytes, bytearray):
        return value
    if type(value).__name__ == "mmap" and type(value).__module__ == "mmap":
        return value
    raise ValueError("%s must be exact bytes, bytearray or mmap" % label)


def _exact_spec(spec):
    _exact_dict(spec, "spec")
    for key in spec:
        _exact_str(key, "spec key")
    _exact_value(spec, "spec")
    return spec


def _exact_image(image):
    if type(image) in (str, bytes, bytearray, int, float, bool, list, tuple,
                       dict, set, frozenset, type(None)):
        raise ValueError("image must be an exact image object")
    if not (callable(getattr(image, "read", None)) or
            callable(getattr(image, "offset", None))):
        raise ValueError("image must be an exact image object")
    return image


def _exact_secs(secs):
    _exact_list(secs, "sections")
    for sec in secs:
        _exact_dict(sec, "section")
        for key, value in sec.items():
            _exact_str(key, "section key")
            if key == "name":
                _exact_str(value, "section name")
            else:
                _exact_int(value, "section " + key, 1 << 64, -(1 << 63))
    return secs


def _exact_fde(fde):
    _exact_dict(fde, "fde")
    for key, value in fde.items():
        _exact_str(key, "fde key")
        if value is not None:
            _exact_int(value, "fde " + key)
    return fde


def _exact_condition(condition, message):
    _exact_bool(condition, "condition")
    _exact_str(message, "message")
    return condition



def _exact_tables():
    _exact_tuple(CALLS, "calls")
    _exact_pinned(CALLS, "calls")
    _exact_tuple(FUNCTIONS, "functions")
    _exact_pinned(FUNCTIONS, "functions")
    _exact_path(PACKET, "packet")
    _exact_path(ROOT, "root")
    _exact_dict(SLOTS, "slots")
    _exact_pinned(SLOTS, "slots")
    _exact_str(TARGET, "target")

def body(data, secs, start, end):
    _exact_image_data(data)
    _exact_secs(secs)
    _exact_int(start, "start", 1 << 128, -(1 << 128))
    _exact_int(end, "end", 1 << 128, -(1 << 128))
    _exact_tables()
    matches=[s for s in secs if s["type"]!=8 and s["flags"]&4
             and s["address"]<=start<end<=s["address"]+s["size"]]
    if len(matches)!=1: raise ValueError("Ambiguous executable extent")
    s=matches[0];off=s["offset"]+start-s["address"]
    return data[off:off+end-start]

def decoded(data, secs, start, end):
    _exact_image_data(data)
    _exact_secs(secs)
    _exact_int(start, "start", 1 << 128, -(1 << 128))
    _exact_int(end, "end", 1 << 128, -(1 << 128))
    _exact_tables()
    from capstone import Cs, CS_ARCH_X86, CS_MODE_64
    raw=body(data,secs,start,end)
    instructions=list(Cs(CS_ARCH_X86,CS_MODE_64).disasm(raw,start))
    if sum(i.size for i in instructions)!=len(raw):
        raise ValueError("Incomplete Capstone partition")
    return [{"address":hex(i.address),"bytes":i.bytes.hex(),
             "mnemonic":i.mnemonic,"operands":i.op_str} for i in instructions]

def gnu_rows(text):
    _exact_str(text, "text")
    _exact_tables()
    rows=[]
    for line in text.splitlines():
        parts=line.split("\t")
        if len(parts)>=3 and re.fullmatch(r"\s*[0-9a-f]+:",parts[0]):
            if not re.fullmatch(r"(?:[0-9a-f]{2} +)+",parts[1]+" "):
                raise ValueError("Malformed GNU byte row")
            raw=bytes.fromhex(parts[1])
            if not raw: raise ValueError("Empty GNU instruction")
            rows.append((int(parts[0].strip()[:-1],16),raw.hex()))
    return rows

def relocations(data):
    _exact_image_data(data)
    _exact_tables()
    sh=struct.unpack_from("<Q",data,40)[0]
    size,n,ni=struct.unpack_from("<HHH",data,58)
    rows=[struct.unpack_from("<IIQQQQIIQQ",data,sh+i*size) for i in range(n)]
    result={}
    for s in rows:
        if s[1]!=4: continue
        if s[5]%24: raise ValueError("Invalid RELA section extent")
        for off in range(s[4],s[4]+s[5],24):
            slot,info,addend=struct.unpack_from("<QQq",data,off)
            if slot not in SLOTS: continue
            if slot in result: raise ValueError("Duplicate relevant relocation")
            name=None
            if info>>32:
                sym=rows[s[6]];strings=rows[sym[6]]
                no=struct.unpack_from("<I",data,sym[4]+(info>>32)*24)[0]
                at=strings[4]+no
                name=data[at:data.index(b"\0",at)].decode()
            result[slot]=(info&0xffffffff,name,addend)
    if result!=SLOTS: raise ValueError("Indirect helper relocation changed")
    return {hex(k):list(v) for k,v in sorted(result.items())}

def facts(data):
    _exact_image_data(data)
    _exact_tables()
    if len(data)!=105896032 or hashlib.sha256(data).hexdigest()!=TARGET:
        raise ValueError("Wrong complete Node115 artifact")
    secs,table=unwind_index(data)
    _,fdes=eh_frame_records(data,secs)
    by_start={f["start"]:f for f in fdes}
    indexed={f["start"]:f["fde"] for f in table}
    for _,start,end,digest in FUNCTIONS:
        f=by_start.get(start)
        if f is None or f["end"]!=end or indexed.get(start)!=f["fde"]:
            raise ValueError("FDE/header boundary changed")
        if hashlib.sha256(body(data,secs,start,end)).hexdigest()!=digest:
            raise ValueError("Complete body changed")
    for address,target in CALLS:
        owner=next((f for _,s,e,_ in FUNCTIONS for f in [by_start[s]]
                    if s<=address<e),None)
        if owner is None: raise ValueError("Caller outside declared owners")
        rows=decoded(data,secs,owner["start"],owner["end"])
        ins=next((r for r in rows if int(r["address"],16)==address),None)
        if ins is None or ins["mnemonic"]!="call" or ins["operands"]!=hex(target):
            raise ValueError("Unqualified direct call")
    literal=b"invalid bool value, must be 0 or 1"
    s=next(s for s in secs if s["type"]!=8 and
           s["address"]<=0x602150<0x602150+len(literal)<=s["address"]+s["size"])
    off=s["offset"]+0x602150-s["address"]
    if data[off:off+len(literal)]!=literal:raise ValueError("Diagnostic changed")
    return secs,relocations(data)

def verify(data, packet=PACKET):
    _exact_image_data(data)
    _exact_path(packet, "packet")
    _exact_tables()
    secs,slots=facts(data)
    total=0
    for label,start,end,_ in FUNCTIONS:
        expected=decoded(data,secs,start,end)
        stored=json.loads((packet/(label+".capstone.json")).read_text())
        if stored!=expected: raise ValueError("Capstone rows changed: "+label)
        native=gnu_rows((packet/(label+".objdump")).read_text(encoding="utf-8"))
        if native!=[(int(r["address"],16),r["bytes"]) for r in expected]:
            raise ValueError("Independent GNU partition mismatch: "+label)
        total+=len(expected)
    recorded=json.loads((packet/"records.json").read_text())
    if (recorded["targetSha256"]!=TARGET or recorded["relocations"]!=slots
        or recorded["directCalls"]!=[[hex(a),hex(t)] for a,t in CALLS]
        or recorded["sourceBase"]!="05bc2de303c05525b71e7e257426e741bc66a390"
        or recorded["coordinates"]!="linked ELF VA before load bias"
        or recorded["normalizationMasks"]!=[]
        or recorded["capturedCodeExecuted"] is not False):
        raise ValueError("Recorded identity/helper closure changed")
    return {"targetSha256":TARGET,"rootAndScalarBytes":1387,
            "callerContextBytes":4592,"functions":6,"instructions":total,
            "capturedCodeExecuted":False,"componentGatesChanged":False}

def collect(artifact, packet, objdump):
    data=artifact.read_bytes()
    secs,slots=facts(data)
    if not objdump.is_absolute() or not objdump.is_file():
        raise ValueError("Use an explicit installed GNU objdump executable")
    version=subprocess.check_output([str(objdump),"--version"],timeout=10).decode()
    if "GNU objdump" not in version: raise ValueError("GNU objdump required")
    packet.mkdir(parents=True,exist_ok=False)
    # A relative artifact argument preserves unredacted original stdout
    # without publishing this operator's absolute filesystem path.
    relative=artifact.resolve().relative_to(ROOT.resolve())
    import capstone
    for label,start,end,_ in FUNCTIONS:
        rows=decoded(data,secs,start,end)
        (packet/(label+".capstone.json")).write_bytes(
            (json.dumps(rows,indent=2)+"\n").encode())
        command=[str(objdump),"-d","-Mintel","--insn-width=16",
                 "--start-address="+hex(start),"--stop-address="+hex(end),str(relative)]
        p=subprocess.run(command,cwd=ROOT,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                         check=True,timeout=30)
        (packet/(label+".objdump")).write_bytes(p.stdout)
        if p.stderr: raise ValueError("Unexpected GNU stderr")
    records={"targetSha256":TARGET,"coordinates":"linked ELF VA before load bias",
             "relocations":slots,"directCalls":[[hex(a),hex(t)] for a,t in CALLS],
             "gnuVersion":version.splitlines()[0],"capstoneBindingVersion":capstone.__version__,
             "sourceBase":"05bc2de303c05525b71e7e257426e741bc66a390",
             "normalizationMasks":[],"capturedCodeExecuted":False}
    (packet/"records.json").write_bytes((json.dumps(records,indent=2)+"\n").encode())
    return verify(data,packet)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--artifact",type=Path,default=ROOT/"artifacts/node/115/hl-node")
    p.add_argument("--packet",type=Path,default=PACKET)
    p.add_argument("--collect",action="store_true")
    p.add_argument("--objdump",type=Path)
    a=p.parse_args()
    if a.collect:
        if a.objdump is None: p.error("--collect requires --objdump")
        result=collect(a.artifact,a.packet,a.objdump)
    else: result=verify(a.artifact.read_bytes(),a.packet)
    print(json.dumps(result,sort_keys=True))
if __name__=="__main__": main()
