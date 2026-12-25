#!/usr/bin/env python3
"""RE-010 #3912. Rebuild and audit the two #115 MultiSig prechecks offline."""
import argparse
import importlib.util
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
VECTORS = HERE.parent / "RE-010-i3912-delay-weight-multisig-emulation-115/vectors.jsonl"
ADMISSION = HERE.parent / "RE-008-node115-staking-identity-batch-2/verify.py"
spec = importlib.util.spec_from_file_location("admission", ADMISSION)
admission = importlib.util.module_from_spec(spec)
spec.loader.exec_module(admission)
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as x86
import unwind_compare_115 as unwind
from byte_progress import compare, digest, require

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
VECTOR_SHA = "9e99162d6732861d91207b47f614dd15664f17185f2bce67616faedcb56986a2"
FLAGS = ["--edition=2024", "--crate-type=rlib", "--crate-name=p", "-Copt-level=3",
         "-Coverflow-checks=yes", "-Ccodegen-units=4", "-Crelocation-model=pie",
         "-Cllvm-args=--inlinehint-threshold=350"]
LENGTH = 1751
# Name, start, parent, admission helper, FDE, LSDA, raw equal bytes.
TWINS = [
    ("precheck_narrow", 0x4d90ee0, 0x5921e20, 0x4d907c0, 0x12f4674, 0x3760f8, 1699),
    ("precheck_wide",   0x4d915c0, 0x5921480, 0x4d909b0, 0x12f46c8, 0x376120, 1700),
]
# The only instruction changes between the two unlinked STT_FUNCs.
STATE = {0xb2: 0xb9a, 0xf8: 0x4018, 0x10b: 0x4020, 0x11b: 0x4028,
         0x1cb: 0x4018, 0x1ea: 0x4030, 0x1f3: 0x4028, 0x206: 0x4020,
         0x24b: 0x978, 0x265: 0x968, 0x26c: 0x9a0, 0x273: 0x9a8, 0x348: 0x970}
SITES = [(0,1196,0,0), (1196,330,1724,0), (1526,201,0,0),
         (1727,10,1745,1), (1737,14,0,0)]
# Dynamic relocation type, symbol or addend.
DYNAMIC = {
    0x64e7860: (8,0x36c2030), 0x64dfb50: (6,"memcmp"), 0x64e8120: (8,0x36c3180),
    0x64df4c0: (8,0x1680cab), 0x64ee178: (7,"_Unwind_Resume"), 0x64efa28: (8,0x5cad7b0),
}
SIZES = {0x36c2030:30, 0x4554610:455, 0x4717440:363, 0x3ed26e0:290,
         0x4d907c0:483, 0x4d909b0:483, 0x51d19b0:207, 0x36c3180:8648,
         0x51d3200:547, 0x5242510:139, 0x1680cab:20, 0x5cad7b0:1439}


def plan(twin):
    # The object must independently provide every offset, type and addend.
    return [
        (0xbe, 9, "signer_class", 0x64e7860),
        (0x175, 9, "memcmp", 0x64dfb50),
        (0x1d8, 4, "16binary_search_by17h", 0x4554610),
        (0x27e, 4, "4hash17h", 0x4717440),
        (0x28e, 4, "12get_index_of17h", 0x3ed26e0),
        (0x2ad, 4, twin[0].replace("precheck", "admit"), twin[3]),
        (0x308, 4, "3get17h", 0x51d19b0),
        (0x4d4, 9, "payload_signer", 0x64e8120),
        (0x578, 9, "memcmp", 0x64dfb50),
        (0x5f2, 4, "6insert17h", 0x51d3200),
        (0x6b3, 4, "Drop$GT$4drop17h", 0x5242510),
        (0x6c5, 4, "Drop$GT$4drop17h", 0x5242510),
        (0x6cd, 4, "_Unwind_Resume", 0x63f0a50),
        (0x6d3, 9, "16panic_in_cleanup", 0x64df4c0),
    ]


def pc(data, base, offset):
    return base + offset + 4 + struct.unpack_from("<i", data, offset)[0]


def instructions(body):
    pos, rows = 0, {}
    while pos < len(body):
        ins = x86.decode(lambda i,n: body[i:i+n], pos)
        require(pos < ins.next <= len(body), "instruction boundary")
        rows[pos] = ins
        pos = ins.next
    return rows


class Node(unwind.Image):
    def __init__(self):
        data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        require(digest(data) == SHA, "Linux node #115 SHA-256")
        super().__init__(data, unwind.TARGET_NAMES)
        self.sections = list(self.secs.values())

    read = admission.base.Node.read
    relative = admission.base.Node.relative

    def body_at(self, start, size=None):
        f = self.fdes[start]
        require(size is None or f["end"] == start + size, f"FDE extent {start:#x}")
        return self.body(start, f["end"] - start)

    def dynamic(self):
        symbols = list(self._symtab(".dynsym", ".dynstr"))
        found = {}
        for name in (".rela.dyn", ".rela.plt"):
            s = self.secs[name]
            for slot, info, add in struct.iter_unpack("<QQq", memoryview(self.data)[s["offset"]:s["offset"]+s["size"]]):
                if slot in DYNAMIC:
                    kind, index = info & 0xffffffff, info >> 32
                    require(slot not in found and ((kind == 8 and index == 0) or
                            (kind in (6,7) and add == 0 and index)), "invalid slot")
                    found[slot] = (kind, add if kind == 8 else symbols[index][0])
        require(found == DYNAMIC, "GOT, PLT or personality binding")
        stub = self.read(0x63f0a50, 6)
        require(stub[:2] == b"\xff\x25" and pc(stub, 0x63f0a50, 2) == 0x64ee178, "_Unwind_Resume PLT")
        return [[k,*v] for k,v in sorted(found.items())]


def caller(node, twin):
    _, start, parent, *_ = twin
    body = node.body_at(parent, 2450)
    code = instructions(body[:0xbd])
    # Check the branch, input references and the result tag, in both parents.
    require(code[0x21].op == "cmp" and code[0x21].a == ("m",6,None,1,16,False)
            and code[0x21].b == ("i",0xba) and code[0x21].width == 4
            and (code[0x28].cc,code[0x28].target) == (5,0xdb), "outer MultiSig case")
    for off, reg, disp in ((0x2e,13,0x18),(0x32,13,0x15d),(0x3e,13,0x150),
                           (0x4b,13,0x148),(0x52,13,0),(0x56,13,8),
                           (0x5a,14,16),(0x62,14,0),(0x6b,4,0x60),
                           (0x70,4,0x80),(0x78,4,0x40),(0x8c,4,0x80)):
        require(code[off].b == ("m",reg,None,1,disp,False), f"caller field {off:#x}")
    require(code[0x80].a == ("r",10) and code[0x82].a == ("r",0)
            and code[0x83].op == "call" and parent + code[0x83].target == start
            and code[0xb2].b == ("i",0x1a2) and (code[0xb7].cc,code[0xb7].target) == (5,0x278),
            "precheck call or result branch")
    return dict(**node.fdes[parent], body_sha256=digest(body), call=parent+0x83,
                guard=parent+0x21, result=parent+0xb2, error=parent+0x278)


def class_table(node):
    # 30-byte class helper. Below 0x86, cmovae retains index 20.
    body = node.body_at(0x36c2030,30)
    rows = instructions(body)
    require([i.op for i in rows.values()] == ["mov","sub","mov","cmov","lea","movzx","ret"]
            and rows[3].b == ("i",0x86) and rows[9].b == ("i",20) and rows[14].cc == 3
            and pc(body,0x36c2030,21) == 0x79dd60, "signer class mapping")
    classes = node.read(0x79dd60,92)
    require(set(classes) == set(range(5)), "signer class values")
    return classes


def function(obj, name):
    hits = [f for f in obj.functions() if name in f[0]]
    require(len(hits) == 1, "unique STT_FUNC "+name)
    _, sh, offset, size = hits[0]
    h = obj.sh[sh]
    require(h[1] == 1 and h[2] & 4 and offset+size <= h[5], "executable function extent")
    rels = [(at-offset,kind,add,obj.symbol(symbol))
            for at,(kind,symbol,add) in sorted(obj.relocations(sh).items())
            if offset <= at < offset+size]
    file_at = h[4]+offset
    return obj.data[file_at:file_at+size], rels, (sh,offset), file_at


def bindings(twin, body, target, rels):
    expected = plan(twin)
    require(len(rels) == len(expected), "precheck RELA count")
    links = []
    for (pos,kind,add,sym), (off,want,role,addr) in zip(rels,expected):
        require((pos,kind,add) == (off,want,-4) and (role in sym if sym.startswith("_") else role == sym), f"RELA {pos:#x} {sym}")
        opcode = b"\xe8" if kind == 4 else b"\xff\x15"
        require(body[pos-len(opcode):pos] == target[pos-len(opcode):pos] == opcode
                and body[pos:pos+4] == bytes(4), "call opcode or unlinked operand")
        require(pc(target,twin[1],pos) == addr, f"call destination {pos:#x}")
        links.append(dict(offset=pos,symbol=sym,destination=addr))
    require(rels[10][3] == rels[11][3], "same normal and unwind drop")
    return links


def flow(body, rels, delta):
    code = instructions(body)
    require(len(code) == 357, "instruction count")
    edges = []
    for pos, ins in code.items():
        if ins.op in ("jcc","jmp"):
            require(ins.target in code, "branch outside the window or into an instruction")
            edges.append((pos,ins.cc,ins.target))
        require(ins.op != "jmpi" and (ins.rip_at is None or ins.op == "calli"), "extra indirect reference")
    require(len(edges) == 42, "branch census")
    calls = [i.next-4 for i in code.values() if i.op in ("call","calli")]
    require(calls == [r[0] for r in rels], "call/RELA correspondence")
    for pos, disp in STATE.items():
        item = code[pos]
        require(item.b[0] == "m" and item.b[4] == disp+delta and item.size == 7,
                f"exchange field {pos:#x}")
    tags = [(i.va,i.b[1]) for i in code.values()
            if i.op == "mov" and i.a == ("m",3,None,1,0,False) and i.b[0] == "i" and i.width == 2]
    require(tags == [(0x39,0x121),(0x76,0x12b),(0x21b,0x123),(0x33a,0x158),
                     (0x37f,0x12c),(0x620,0x125),(0x62a,0x12d),(0x645,0x1a2)], "result tags")
    for pos,value in ((0x30,0xba),(0x330,10),(0x2d1,0x1a2),(0x4f1,0x1a2)):
        require(code[pos].op == "cmp" and code[pos].b == ("i",value), "guard or propagated status")

    def reachable(*roots):
        pending, seen = list(roots), set()
        while pending:
            pos = pending.pop()
            if pos in seen:
                continue
            seen.add(pos)
            ins = code[pos]
            if ins.op in ("jmp","jcc"):
                pending.append(ins.target)
            if ins.op not in ("jmp","ret") and pos not in (0x6cc,0x6d1):
                pending.append(ins.next)
        return seen

    normal = reachable(0)
    require(len(normal) == 351 and reachable(0,0x6bc,0x6d1) == set(code), "normal and LSDA reachability")
    return dict(instructions=len(code), normal=len(normal), unwind_only=sorted(set(code)-normal),
                branches=edges, tag_stores=tags, state_fields=[(i,x+delta) for i,x in STATE.items()])


def frame(node, twin, obj, place):
    name,start,_,_,fde,lsda,_ = twin
    target = node.fdes[start]
    require(target == dict(start=start, end=start+LENGTH, fde=fde, cie=0x103d604, lsda=lsda), "target FDE")
    require(node.cies[target["cie"]]["personality_slot"] == 0x64efa28, "CIE personality slot")
    saved, linked = obj.frame(*place), node.frame(start)
    require(saved and not unwind.differences(saved,linked), "CFI, personality or LSDA mismatch")
    require(saved["sites"] == SITES and saved["filters"] == {1:(-1,)} and saved["types"] == ()
            and saved["personality"] == "rust_eh_personality", "exception routing")
    section, pos, end, (cie,_), cie_at = obj._sites[place]
    rels = obj.relocations(section)
    fields = [(at,kind,add,obj.symbol(sym)) for at,(kind,sym,add) in rels.items()
              if cie_at <= at < cie_at+len(cie) or pos <= at < end]
    require([(i,k,a) for i,k,a,_ in fields] == [(cie_at+19,2,0),(pos+8,2,0),(pos+17,2,0)]
            and fields[0][3] == "DW.ref.rust_eh_personality" and obj.place(rels[pos+8]) == place,
            "CIE and FDE relocations")
    tab, at = obj.place(rels[pos+17])
    table = obj.section(tab)
    require(at == 0 and not obj.relocations(tab) and obj.section_name(tab) == ".gcc_except_table."+name
            and len(table) == 40 and table == node.read(lsda,40), "whole LSDA including padding")
    return dict(**target, cie_bytes=node._record_bytes(target["cie"]).hex(),
                fde_bytes=node._record_bytes(fde).hex(), object_cie=cie.hex(),
                object_fde=obj.section(section)[pos:end].hex(), object_relocations=fields,
                lsda_bytes=table.hex(), call_sites=saved["sites"], filters=saved["filters"],
                personality=saved["personality"], cfa=saved["cfa"].hex())


def record(node, twin, obj):
    name,start,_,_,_,_,raw = twin
    body, rels, place, offset = function(obj,name)
    target = node.body_at(start,LENGTH)
    require(len(body) == LENGTH and obj.section_name(place[0]) == ".text."+name
            and obj.section(place[0]) == body, "STT_FUNC does not fill its text section")
    links = bindings(twin,body,target,rels)
    masks = admission.masks(rels)
    result = compare(body,target,masks)
    require(result["relocation_qualified"] and result["raw_equal_bytes"] == raw, "raw or fixed bytes")
    cfg = flow(body,rels,0 if twin == TWINS[0] else 0xb70)
    require(cfg == flow(target,rels,0 if twin == TWINS[0] else 0xb70), "branch graph mismatch")
    return dict(name=name,start=start,end=start+LENGTH,source_offset=offset,
                source_body_sha256=digest(body),target_body_sha256=digest(target),
                relocations=masks,bindings=links,comparison=result,control_flow=cfg,
                unwind=frame(node,twin,obj,place),caller=caller(node,twin))


def evaluate(node, data):
    require(data[:6] == b"\x7fELF\x02\x01" and struct.unpack_from("<HH",data,16) == (1,62), "ELF64 x86-64 ET_REL")
    obj = unwind.Object(data)
    records = [record(node,t,obj) for t in TWINS]
    offsets = [r["source_offset"] for r in records]
    left,right = [data[i:i+LENGTH] for i in offsets]
    require(offsets[0]+LENGTH <= offsets[1], "overlapping text")
    require({i for i,(a,b) in enumerate(zip(left,right)) if a!=b} ==
            {p+d for p in STATE for d in (3,4)}, "unexpected unlinked twin differences")
    helpers = [dict(**node.fdes[k], body_sha256=digest(node.body_at(k,size))) for k,size in SIZES.items()]
    require(digest(VECTORS.read_bytes()) == VECTOR_SHA, "reference vectors changed")
    return dict(node_sha256=SHA, source="precheck.bin", object_sha256=digest(data),
                probe_sha256=digest((HERE/"probe.rs").read_bytes()), flags=FLAGS,
                class_table_sha256=digest(class_table(node)), dynamic=node.dynamic(),
                target_helpers=helpers,records=records)


def candidate(doc):
    folder = HERE.relative_to(ROOT)
    evidence = str(folder/"comparison.json")
    windows = []
    for index,r in enumerate(doc["records"]):
        addr = r["start"]
        windows.append(dict(id=f"node115-aw-multisig-precheck-{addr:x}",
            label=f"MultiSig precheck, {r['name'].split('_')[-1]} exchange layout ({addr:#x})",
            target="node115",component="action-wire",start=addr,end=r["end"],
            target_body_sha256=r["target_body_sha256"],
            source=dict(path=str(folder/doc["source"]),encoding="binary",offset=r["source_offset"],
                        length=LENGTH,body_sha256=r["source_body_sha256"]),
            source_kind="Independent Rust 1.95.0, unlinked x86-64 ELF relocatable object",
            boundary_basis="Complete #115 FDE and STT_FUNC, all 357 instructions, CIE, CFA, LSDA and 14 call operands",
            evidence=evidence,relocations=dict(path=evidence,pointer=["records",index,"relocations"])))
    return dict(schema_version=1,windows=windows)


def encode(value):
    return json.dumps(value, indent=2, sort_keys=True)+"\n"


def cases(node):
    blob = VECTORS.read_bytes()
    require(digest(blob) == VECTOR_SHA, "reference vectors changed")
    classes = class_table(node)
    rows = []
    for line in blob.splitlines():
        row = json.loads(line)
        c, e = row["case"], row["expected"]
        if c["suite"] != "multisig_precheck":
            continue
        index = c["inner_tag"] - 0x86
        require(index < 92 and e["user_hex"] == ("21"*20 if e["status"] == 0x1a2 else None),
                "success fixture")
        payload = bytes(range(0x30,0x9e))
        require(e["err_payload_sha256"] == (digest(payload) if e["status"] == 0x7e else None),
                "payload error fixture")

        def field(value):
            if type(value) is bool:
                return str(int(value))
            if value is None:
                return "-"
            if isinstance(value,list):
                return ",".join(map(str,value))
            return str(value)
        keys = ("sig_keys","threshold","outer_key","flip_byte","has_account","account_mode",
                "is_l1_user","l1_mode","has_alias","alias_target","authorized_keys","auth_multilevel",
                "chain","nonce","has_vault","expires_after")
        values = [c["id"],c["inner_tag"],classes[index if index >= 0 else 20],
                  *(c[k] for k in keys),e["status"],e["calls"]]
        rows.append("\t".join(map(field,values)))
    require(len(rows) == 138, "case count")
    return "\n".join(rows)+"\n"


def compile_probe(builder, source, flags=FLAGS):
    path = builder.folder
    (path/"probe.rs").write_text(source)
    builder.rustc(*flags,"--extern","indexmap=libindexmap.rlib","probe.rs","-o","libp.rlib")
    return [unwind.Object(data) for data in admission.base.members((path/"libp.rlib").read_bytes())]


def owner(objects, name):
    hits = [o for o in objects if any(name in names for names,*_ in o.functions())]
    require(len(hits) == 1, "single archive member for "+name)
    return hits[0]


def replay(builder, node, obj):
    path = builder.folder
    shutil.copyfile(HERE/"replay.rs",path/"replay.rs")
    (path/"cases.tsv").write_text(cases(node))
    builder.rustc("--edition=2024","--extern","p=libp.rlib","-Copt-level=2","-Ccodegen-units=1",
                  "-Clink-arg=-Wl,--no-relax","replay.rs","-o","replay")
    # Prove the executable being exercised contains these two object bodies.
    exe = unwind.Image((path/"replay").read_bytes())
    for name,*_ in TWINS:
        addr = exe.symbols[name]
        require(exe.fdes[addr]["end"] == addr+LENGTH, "replay extent")
        b,r,_,_ = function(obj,name)
        require(compare(b,exe.body(addr,LENGTH),admission.masks(r))["relocation_qualified"], "replay text")
    result = subprocess.run([str(path/"replay")],cwd=path,check=True,capture_output=True,text=True)
    require(result.stdout.strip()=="PASS 138 reference cases x 2 layouts and 2 synthetic unwind resumes",
            "replay result")
    print(result.stdout.strip())


def check_map(node, start, target, rels):
    # The four data references are panic locations. Their host source prefixes
    # differ and earn no literal credit.
    expected = [
        (0xe2,2,"anon.",0x647a958), (0xe8,9,"panic_const_add_overflow",0x64df520),
        (0xfe,2,"anon.",0x647a970), (0x104,9,"panic_const_add_overflow",0x64df520),
        (0x10b,2,"anon.",0x647a850), (0x111,9,"panic_bounds_check",0x64df620),
        (0x118,2,"anon.",0x647a940), (0x11e,9,"panic_const_add_overflow",0x64df520),
    ]
    require(len(rels) == len(expected), "index lookup relocation count")
    locations = []
    for (at,kind,add,sym),(pos,want,fragment,dest) in zip(rels,expected):
        require((at,kind,add) == (pos,want,-4) and fragment in sym and pc(target,start,pos) == dest,
                f"IndexMapCore::get_index_of field {pos:#x}")
        if kind == 2:
            _,size,line,column = struct.unpack("<QQII",node.read(dest,24))
            path = node.read(node.relative(dest),size)
            suffix = b"indexmap/src/map/core.rs" if pos == 0x10b else b"hashbrown-0.15.2/src/raw/mod.rs"
            require(path.endswith(suffix), "panic location path")
            locations.append([dest,suffix.decode(),line,column])
        else:
            require(node.relative(dest) == (0x1680cbf if pos == 0x111 else 0x1681da0), "panic call")
    return locations


def helper_report(node, objects):
    obj = owner(objects,"precheck_narrow")
    links = function(obj,"precheck_narrow")[1]
    exact, gaps, jumps = [], [], {}
    # Body extents are determined independently. These rows never enter the candidate.
    for start,sym in [(0x4554610,links[2][3]),(0x3ed26e0,links[4][3]),
                      (0x51d19b0,links[6][3]),(0x4d907c0,"admit_narrow"),(0x4d909b0,"admit_wide")]:
        helper = owner(objects,sym)
        b,r,place,_ = function(helper,sym)
        target = node.body_at(start)
        require(len(b) == len(target), "helper extent")
        result = compare(b,target,admission.masks(r))
        require(result["relocation_qualified"] and not unwind.differences(helper.frame(*place),node.frame(start)),
                f"helper mismatch {start:#x}")
        locations = []
        if sym.startswith("admit_"):
            # Reuse the earlier work item's table, call, listing and location validator.
            elf = admission.base.Object(helper.data)
            r = admission.named(elf,sym,elf.function(sym)[1])
            admission.check_bindings(sym,target,r)
            jumps[sym] = admission.tables(elf,sym)
        elif start == 0x3ed26e0:
            locations = check_map(node,start,target,r)
        else:
            offsets = [0x29] if start == 0x51d19b0 else [0x44,0xe0,0x10a,0x16d,0x198]
            require(r == [(at,9,-4,"memcmp") for at in offsets]
                    and all(pc(target,start,i) == 0x64dfb50 for i in offsets),"helper memcmp slots")
        exact.append(dict(start=start,size=len(b),symbol=sym,source_sha256=digest(b),
                          unwind_equal=True,relocations=r,comparison=result,panic_locations=locations))
    admission.check_data(node,jumps)
    for start,role,sym in [(0x4717440,"IndexMap::hash",links[3][3]),
                           (0x51d3200,"BTreeMap::insert",links[9][3]),
                           (0x5242510,"BTreeMap::drop",links[10][3]),
                           (0x55fedb0,"known_user_narrow","known_user_narrow"),
                           (0x55feb90,"known_user_wide","known_user_wide")]:
        b,r,_,_ = function(owner(objects,sym),sym)
        dest = node.body_at(start)
        gaps.append(dict(role=role,start=start,object_size=len(b),target_size=len(dest),
                         source_sha256=digest(b),target_sha256=digest(dest),object_relocations=len(r)))
    require(all(g["object_size"] != g["target_size"] for g in gaps), "revisit changed helper extents")
    return dict(same_build=exact,jump_tables=jumps,same_build_extent_gaps=gaps)


def admission_profile(node, builder, source):
    # The previous packet's default profile preserves both known-user functions.
    objects = compile_probe(builder,source,admission.base.FLAGS)
    found = {}
    for name in admission.FUNCTIONS:
        obj = admission.base.Object(owner(objects,name).data)
        code, rels = obj.function(name)
        found[name] = code, admission.named(obj,name,rels), admission.tables(obj,name)
    rows, _, _ = admission.evaluate(node,found)
    counts = [len(function(owner(objects,t[0]),t[0])[0]) for t in TWINS]
    require(counts == [1785,1785], "baseline control changed")
    return dict(flags=admission.base.FLAGS,precheck_lengths=counts,
                helpers=[{k:r[k] for k in ("name","start","end","source_body_sha256","target_body_sha256","comparison")}
                         for r in rows])


def corrupt(data, offset):
    return data[:offset] + bytes([data[offset]^1]) + data[offset+1:]


def controls(node, data):
    obj = unwind.Object(data)
    fixed = source_fields = destination_fields = rela_rows = unwind_fields = 0
    for twin in TWINS:
        name, start, *_ = twin
        body, rels, place, _ = function(obj,name)
        target = node.body_at(start)
        masks = admission.masks(rels)
        fields = {i for p,*_ in rels for i in range(p,p+4)}
        for i in range(len(body)):
            bad = corrupt(body,i)
            if i in fields:
                require(admission.rejected(lambda: bindings(twin,bad,target,rels)), "nonzero source operand")
                source_fields += 1
                require(admission.rejected(lambda: bindings(twin,body,corrupt(target,i),rels)), "moved call target")
                destination_fields += 1
            else:
                require(not compare(bad,target,masks)["relocation_qualified"], "fixed byte accepted")
                fixed += 1
        for j,(pos,k,add,sym) in enumerate(rels):
            for changed in ((pos+1,k,add,sym),(pos,2,add,sym),(pos,k,add+1,sym),(pos,k,add,"other")):
                bad_rels = rels[:j] + [changed] + rels[j+1:]
                require(admission.rejected(lambda: bindings(twin,body,target,bad_rels)), "altered relocation accepted")
                rela_rows += 1
        obj.frame(*place)
        sh,at,end,_,cie = obj._sites[place]
        tab,_ = obj.place(obj.relocations(sh)[at+17])
        # CIE initial rule, range, CFA instruction, landing pad, action filter and LSDA padding.
        for i in [obj.sh[sh][4]+p for p in (cie+27,at+12,at+23)] + [obj.sh[tab][4]+p for p in (14,34,39)]:
            require(admission.rejected(lambda: frame(node,twin,unwind.Object(corrupt(data,i)),place)),
                    "altered unwind record accepted")
            unwind_fields += 1
    print(f"Rejected mutations: {fixed} fixed bytes, {source_fields} object call bytes, "
          f"{destination_fields} target call bytes, {rela_rows} RELA changes, {unwind_fields} unwind changes")


MUTATIONS = {
    "nested action": ("inner.tag == 0xba","inner.tag == 0xbb"),
    "outer mismatch": ("authenticated != outer","authenticated == outer"),
    "admission": ("SignerClass::Anyone | SignerClass::KnownUser","SignerClass::Anyone"),
    "account": ("exchange.account(user.get())","exchange.account(wrapper.outer)"),
    "L1 user": ("exchange.l1_user(wrapper.outer)","exchange.l1_user(user.get())"),
    "outer membership": ("contains(&resolved)","contains(&wrapper.outer)"),
    "cap": ("signatures.len() > 10","signatures.len() >= 10"),
    "stride": ("SignatureSlot(pub [u64; 9])","SignatureSlot(pub [u64; 10])"),
    "context": ("user.get(), wrapper.outer, &context","wrapper.outer, user.get(), &context"),
    "inner membership": ("contains(&signer)","contains(&resolved)"),
    "deduplication": ("unique.len() as u64","wrapper.signatures.len() as u64"),
    "threshold": ("< account.threshold","<= account.threshold"),
    "success payload": ("Ok(user.get())","Ok(wrapper.outer)"),
}


def source_controls(node, builder, source):
    for role,(old,new) in MUTATIONS.items():
        require(source.count(old) == 1, f"source control anchor {role}")
        objects = compile_probe(builder,source.replace(old,new))
        for twin in TWINS:
            obj = owner(objects,twin[0])
            require(admission.rejected(lambda: record(node,twin,obj)), "mutant accepted "+role)
    print(f"Rejected {len(MUTATIONS)} Rust source mutations on each layout")


def rebuild(node):
    source = (HERE/"probe.rs").read_text()
    version = subprocess.check_output(["rustc","+1.95.0","-vV"],text=True)
    require("host: x86_64-unknown-linux-gnu" in version and "commit-hash: 59807616e1fa2540724bfbac14d7976d7e4a3860" in version,
            "expected Linux x86-64 rustc 1.95.0")
    print(version.strip())
    runs = []
    for i in range(2):
        with tempfile.TemporaryDirectory(prefix="precheck-",dir=ROOT/"work") as tmp:
            builder = admission.Builder(Path(tmp))
            objects = compile_probe(builder,source)
            obj = owner(objects,"precheck_narrow")
            require(obj is owner(objects,"precheck_wide"), "both twins in one compiler object")
            print(f"Build {i+1} unlinked ET_REL {digest(obj.data)}")
            report = helper_report(node,objects)
            replay(builder,node,obj)
            report["admission_profile"] = admission_profile(node,builder,source)
            runs.append((obj.data,encode(report)))
            if i == 1:
                source_controls(node,builder,source)
    require(runs[0] == runs[1], "independent builds differ")
    print("Matched 5 direct helpers and their frames. Admission profile separately matches 4 admission/known-user bodies.")
    print("Admission profile prechecks are 1785 bytes each and excluded.")
    return runs[0]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    option = parser.add_mutually_exclusive_group()
    option.add_argument("--static",action="store_true",help="audit retained object without a compiler")
    option.add_argument("--write",action="store_true",help="regenerate evidence and unregistered work/candidate-helper.json")
    args = parser.parse_args()
    node = Node()
    print(f"Linux node #115 {digest(node.data)}")
    obj = HERE/"precheck.bin"
    if args.static:
        data = obj.read_bytes()
        helpers = (HERE/"helpers.json").read_text()
    else:
        (ROOT/"work").mkdir(exist_ok=True)
        data, helpers = rebuild(node)
    doc = evaluate(node,data)
    doc.update(helpers_sha256=digest(helpers.encode()),vectors_sha256=VECTOR_SHA,
               replay_sha256=digest((HERE/"replay.rs").read_bytes()))
    controls(node,data)
    for row in doc["records"]:
        r = row["comparison"]
        print(f"{row['name']} [{row['start']:#x},{row['end']:#x}) raw {r['raw_equal_bytes']}/{LENGTH}, "
              f"fixed {r['equal_non_relocation_bytes']}/{r['non_relocation_bytes']}, "
              "14 calls, 42 branches, CIE/CFA/LSDA equal")
    if args.write:
        obj.write_bytes(data)
        (HERE/"comparison.json").write_text(encode(doc))
        (HERE/"helpers.json").write_text(helpers)
        (ROOT/"work/candidate-helper.json").write_text(encode(candidate(doc)))
    require(obj.read_bytes() == data and (HERE/"comparison.json").read_text() == encode(doc)
            and (HERE/"helpers.json").read_text() == helpers,"retained evidence differs")
    print("PASS two unlinked prechecks. Helper gaps and whole-ELF placement remain open.")


if __name__ == "__main__":
    main()
