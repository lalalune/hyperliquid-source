"""Reproduce the two complete node #115 ABCI prechecks. Read-only by default."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import shutil
import struct
import sys
import tempfile

import capstone as cs

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PACKET = HERE.relative_to(ROOT)
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress as bp
import unwind_compare_115 as uw

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BASE = "0d6d79b979106d7816ce712872cc40f390eaa5cd"
RECORDS = "comparison.json"
LENGTH = 2450
# The alternate workers have identical field roles at different state offsets.
ROUTES = {
    0x5921480: ("recording", 0x5B35F80, 0xB70),
    0x5921E20: ("timed", 0x5B3C230, 0),
}
# Existing ABCI result writers bracketed by the same inventory. Track only incoming edges.
OUTSIDE = {
    0x59229A0: (0x5922BC3, 0x54835F0, (0x548372C,), 0x4D8FCD0),
    0x5922BD0: (0x59230C3, 0x5483230, (0x54832F6, 0x5483369), 0x4D8EAD0),
}
DEST = {
    "multi_recording": 0x4D915C0, "multi_timed": 0x4D90EE0,
    "first_recording": 0x4D909B0, "first_timed": 0x4D907C0,
    "group_recording": 0x4D90D40, "group_timed": 0x4D90BA0,
    "resolve_recording": 0x55E9020, "resolve_timed": 0x55E8D30,
    "lookup_row": 0x4554610, "get_agent": 0x4716B00, "scan_outer": 0x55FFA50,
    "drop_set": 0x5242F10, "drop_error": 0x5951270, "remove_first": 0x51D7780,
    "lookup_token_outer": 0x4717440, "lookup_index_outer": 0x3ED25B0,
    "_Unwind_Resume": 0x63F0A50,
    "classify": 0x64E8108, "sub_owner": 0x64E8118, "panic_in_cleanup": 0x64DF4C0,
    "memcmp": 0x64DFB50, "testnet": 0x93801D, "mainnet": 0x938031, "first_group": 0x459348,
}
GOT = {"classify": 0x36C2FA0, "sub_owner": 0x366AF60, "panic_in_cleanup": 0x1680CAB}
DATA = {"testnet": 20, "mainnet": 20, "first_group": 8}
SITES = [(0, 1619, 0, 0), (1619, 20, 2420, 0), (1639, 784, 0, 0),
         (2423, 13, 2444, 1), (2436, 14, 0, 0)]
DIS = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
DIS.detail = True


def sha(b):
    return hashlib.sha256(b).hexdigest()


def wire(v):
    return json.dumps(v, indent=2, sort_keys=True, default=lambda b: b.hex()) + "\n"


def read(img, section, address, n):
    s = img.secs[section]
    delta = address - s["address"]
    assert 0 <= delta and delta + n <= s["size"]
    start = s["offset"] + delta
    return img.data[start:start+n]


def body(img, a):
    return read(img, ".text", a, img.fdes[a]["end"] - a)


def decode(img, a):
    data = body(img, a)
    ins = list(DIS.disasm(data, a))
    assert sum(i.size for i in ins) == len(data)
    return {i.address - a: i for i in ins}


def relative(i):
    assert i.operands[0].type == cs.CS_OP_IMM
    return i.operands[0].imm


def rip(i):
    assert i.disp_size == 4 and "rip" in i.op_str
    return i.address + i.size + i.disp


def expect(i, opcode, operands):
    assert (i.mnemonic, i.op_str) == (opcode, operands), (hex(i.address), i.op_str)


def direct_xrefs(img):
    """Scan E8/E9 encodings, then independently decode each observed worker."""
    text = img.secs[".text"]
    base, start = text["address"], text["offset"]
    code = memoryview(img.data)[start:start + text["size"]]
    found = []
    query = set(ROUTES) | set(OUTSIDE)
    for m in re.finditer(b"[\xe8\xe9]", code):
        off = m.start()
        if off + 5 <= len(code):
            dst = base + off + 5 + struct.unpack_from("<i", code, off+1)[0]
            if dst in query:
                found.append((dst, base + off))
    expected = [(a, w+0x260) for a, (_, w, _) in ROUTES.items()]
    excluded = []
    for a,(end,owner,sites,child) in OUTSIDE.items():
        assert img.fdes[a]["end"] == end
        callers = decode(img,owner)
        for site in sites:
            inst = callers[site-owner]
            assert inst.mnemonic == "call" and relative(inst) == a
            expected.append((a,site))
        links = [i.address for i in decode(img,a).values()
                 if i.mnemonic == "call" and i.operands[0].type == cs.CS_OP_IMM and relative(i) == child]
        assert len(links) == 1
        excluded.append(dict(start=a,end=end,caller=owner,sites=sites,child=child,child_call=links[0]))
    assert sorted(found) == sorted(expected)
    return excluded


def caller(img, a):
    _, w, _ = ROUTES[a]
    ins = decode(img, w)
    assert len(body(img, w)) == 2552
    expect(ins[0x23E], "cmp", "eax, 0x1a2")
    assert ins[0x243].mnemonic == "jne" and relative(ins[0x243]) == w + 0x300
    expect(ins[0x24C], "mov", "rax, qword ptr [r10]")
    expect(ins[0x24F], "mov", "rdx, qword ptr [rax]")
    expect(ins[0x252], "mov", "rcx, rdi")
    expect(ins[0x255], "lea", "rdi, [rsp + 0x1e0]")
    expect(ins[0x25D], "mov", "rsi, rbx")
    i = ins[0x260]
    assert i.mnemonic == "call" and relative(i) == a
    expect(ins[0x265], "movzx", "r15d, word ptr [rsp + 0x1e0]")
    expect(ins[0x26E], "lea", "rax, [rsp + 0x1e2]")
    return dict(start=w, end=img.fdes[w]["end"], call=i.address, skip=w+0x300,
                guard_start=w+0x23E, instructions=body(img,w)[0x23E:0x276].hex(),
                target_body_sha256=sha(body(img,w)))


def classifier(img):
    """Cross-check the synthetic class choices with the outside jump table."""
    a = GOT["classify"]
    ins = decode(img, a)
    expect(ins[3], "sub", "rsi, 0x86")
    expect(ins[10], "mov", "ecx, 0x14")
    expect(ins[19], "mov", "al, 2")
    table = rip(ins[21])
    assert table == 0x79AB60
    expect(ins[0x30], "mov", "rdi, qword ptr [rdi + 0x20]")
    expect(ins[0x4B], "xor", "eax, eax")
    expect(ins[0x4E], "mov", "al, 1")
    arms = {0x25: "other", 0x30: "nested", 0x4B: "trading", 0x4E: "vault"}
    offsets = struct.unpack("<92i", read(img, ".rodata", table, 368))
    roles = [arms[table + off - a] for off in offsets]
    assert Counter(roles) == {"other": 67, "nested": 1, "trading": 19, "vault": 5}
    src = (ROOT/"src/hl-node/src/vault_address.rs").read_text(encoding="utf-8")
    for label in ("TRADING", "VAULT"):
        match = re.search(r"const " + label + r": [^=]+ = \[([0-9, ]+)\]", src)
        assert [int(i) for i in match[1].split(",")] == [i for i,v in enumerate(roles) if v == label.lower()]
    assert roles.index("nested") == 52
    outer = (HERE/"action.rs").read_text(encoding="utf-8").split("pub enum Action {")[1].split("}")[0]
    names = re.findall(r"^    (\w+)", outer, re.M)
    assert len(names) == len(roles) == 92
    expected = {"Noop": "trading", "ClaimRewards": "other", "MultiSig": "nested",
                "CreateVault": "vault", "VaultModify": "vault",
                "VaultTransfer": "vault", "NetChildVaultPositions": "vault"}
    assert {k: roles[names.index(k)] for k in expected} == expected
    allowed = [names[i] for i in range(92) if 0x100000002080 & (1 << i)]
    assert allowed == ["CreateVault", "NetChildVaultPositions", "VaultTransfer"]
    return dict(start=a, table=table, table_sha256=sha(read(img,".rodata",table,368)),
                roles=roles, tests=expected, chain_exceptions=allowed)


def external_refs(img):
    symbols = [name for name,_,_ in img._symtab(".dynsym", ".dynstr")]
    slots = {DEST["memcmp"]: (6, "memcmp", 0), 0x64EE178: (7, "_Unwind_Resume", 0)}
    for role, dest in GOT.items():
        slots[DEST[role]] = (8, "", dest)
    found = {}
    for name in (".rela.dyn", ".rela.plt"):
        s = img.secs[name]
        data = memoryview(img.data)[s["offset"]:s["offset"]+s["size"]]
        for va, info, add in struct.iter_unpack("<QQq", data):
            if va in slots:
                assert va not in found
                found[va] = (info & 0xFFFFFFFF, symbols[info >> 32], add)
    assert found == slots
    p = DEST["_Unwind_Resume"]
    i = next(DIS.disasm(read(img, ".plt", p, 16),p))
    assert i.mnemonic == "jmp" and rip(i) == 0x64EE178
    assert all(a in img.fdes for a in GOT.values())
    return [dict(address=va, kind=kind, symbol=sym, addend=add)
            for va,(kind,sym,add) in sorted(found.items())]


def local_cfg(ins):
    # Include both landing pads. The final two calls do not return normally.
    pending, seen, edges = [0, 0x974, 0x98C], set(), []
    base = ins[0].address
    while pending:
        off = pending.pop()
        if off in seen:
            continue
        i = ins[off]
        seen.add(off)
        if i.group(cs.CS_GRP_JUMP):
            end = relative(i) - base
            assert end in ins
            pending.append(end)
            edges.append((off, end))
        if i.mnemonic not in ("jmp", "ret") and off not in (0x987, 0x98C):
            pending.append(off+i.size)
    assert seen == set(ins) and len(seen) == 465
    return sorted(edges)


def data_words(img):
    out = {k: read(img, ".rodata", DEST[k], n) for k,n in DATA.items()}
    assert out["first_group"] == bytes(8)
    src = (ROOT/"src/hl-node/src/vault_address.rs").read_text(encoding="utf-8")
    for k in ("mainnet", "testnet"):
        value = re.search(r"HLP_" + k.upper() + r': Address = \*b"([^"]+)"', src)
        assert bytes.fromhex(value[1].replace("\\x","")) == out[k]
    return out


def anchors(ins, a):
    name, _, extra = ROUTES[a]
    # Offsets are from decoded #115 instructions and are compared to the Rust layout assertions.
    positions = {"chain": 0xB9A, "agents": 0x3B80, "owners": 0x3C58,
                 "sub": 0x3CA0, "tracker": 0x4018}
    fields = {k:v+extra for k,v in positions.items()}
    expect(ins[0x21], "cmp", "dword ptr [rsi + 0x10], 0xba")
    expect(ins[0x15B], "cmp", f"rax, qword ptr [r12 + {fields['tracker']:#x}]")
    expect(ins[0x388], "lea", f"rdi, [r12 + {fields['agents']:#x}]")
    expect(ins[0x3EA], "cmp", f"byte ptr [r12 + {fields['chain']:#x}], 3")
    expect(ins[0x45C], "cmp", "byte ptr [r13 + 0x150], 0")
    expect(ins[0x591], "movabs", "rcx, 0x100000002080")
    expect(ins[0x6C2], "lea", f"r13, [r12 + {fields['sub']:#x}]")
    expect(ins[0x701], "add", f"r12, {fields['owners']:#x}")
    expect(ins[0x6AF], "cmp", "rax, 1")
    assert relative(ins[0x6B3]) == a+0x85A and relative(ins[0x6BC]) == a+0x895
    assert relative(ins[0x6FB]) == a+0x895 and relative(ins[0x88F]) == a+0x701
    expect(ins[0x74F], "cmp", "byte ptr [rsp + 0x40], 1")
    expect(ins[0x201], "call", "r12")
    for at, tag in ((0x3A2,0x124), (0x3E0,0x81), (0x48D,0x15), (0x4C7,0x1A2),
                    (0x676,0x15), (0x7B0,0xEB), (0x8A7,7), (0x90F,0xEA)):
        i = ins[at]
        assert i.mnemonic == "mov" and i.op_str.startswith("word ptr [rbx],")
        assert i.operands[1].imm == tag
    expect(ins[0x8F7], "mov", "ax, 0x80")
    expect(ins[0x93C], "mov", "ax, 0x1a2")
    return dict(layout=name, shift=extra, offsets=fields)


def target_operands(ins):
    result = {}
    for off,i in ins.items():
        if "rip" in i.op_str:
            kind = 9 if i.mnemonic in ("call","mov") else 2
            assert i.mnemonic in ("call","mov","movups","lea")
            result[off+i.disp_offset] = (kind, rip(i))
        elif i.mnemonic == "call" and off != 0x201:
            assert i.bytes[0] == 0xE8 and i.imm_size == 4
            result[off+i.imm_offset] = (4,relative(i))
    assert Counter(k for k,_ in result.values()) == {2:3, 4:17, 9:6}
    return result


def source_role(obj, kind, si, words):
    """Use the unlinked symbol, or its sole tail import, to identify each call."""
    sym = obj.symbol(si)
    _, _, section, value, size = obj.syms[si]
    if kind == 2:
        assert obj.section_name(section).startswith(".rodata")
        data = obj.section(section)[value:value + (size or obj.sh[section][5])]
        role, = [k for k,b in words.items() if data == b]
        return role, None
    if kind == 9:
        assert section == 0
        role = "panic_in_cleanup" if sym.endswith("16panic_in_cleanup") else sym
        assert role in GOT or role == "memcmp"
        return role, None
    assert kind == 4
    if sym == "_Unwind_Resume":
        assert section == 0
        return sym, None
    helper = obj.section(section)
    assert obj.section_name(section).startswith(".text.") and value == 0
    if "drop_in_place" in sym:
        if "BTreeSet" in sym:
            return "drop_set", len(helper)
        assert "pair..Error" in sym
        return "drop_error", len(helper)
    if sym == "remove_first":
        (off,(ty,s,add)), = obj.relocations(section).items()
        assert (off,ty,add) == (4,4,-4)
        assert "BTreeMap" in obj.symbol(s) and "6remove" in obj.symbol(s)
        return sym, len(helper)
    # Deliberately opaque callback wrappers. No comparison credit for these callees.
    assert helper == b"\xff\x25" + bytes(4)
    (off,(ty,ref,add)), = obj.relocations(section).items()
    assert (off,ty,add) == (2,9,-4) and obj.syms[ref][2] == 0
    return obj.symbol(ref), len(helper)


def object_row(obj, root, words):
    (index, offset, n), = [(i,off,n) for names,i,off,n in obj.functions() if root in names]
    assert obj.section_name(index) == ".text." + root and obj.sh[index][5] == n == LENGTH
    assert offset == 0 and obj.rela[index][1] == 4 and obj.rela[index][7] == index
    data, spans = obj.body(index,offset,n)
    source_offset = obj.sh[index][4]
    assert obj.data[source_offset:source_offset+n] == data and n == len(data)
    relas, roles = [], []
    for at,(kind,si,addend) in sorted(obj.relocations(index).items()):
        assert kind in (2,4,9) and addend == -4 and data[at:at+4] == bytes(4)
        role, size = source_role(obj,kind,si,words)
        relas.append(dict(offset=at, width=4, kind=kind, addend=addend))
        roles.append(dict(symbol=obj.symbol(si),role=role,source_helper_length=size))
    assert spans == tuple((r["offset"],4) for r in relas) and len(spans) == 26
    assert obj.rela[index][5] == len(relas)*24
    return data, dict(source_symbol=root, source_offset=source_offset, source_length=n,
                      source_body_sha256=sha(data), source_frame=obj.frame(index,offset),
                      relocations=relas, roles=roles)


def frames(source, target):
    assert not uw.differences(source, target)
    assert source["range"] == LENGTH
    assert source["personality"] == "rust_eh_personality"
    assert source["sites"] == target["sites"] == SITES
    assert source["filters"] == target["filters"] == {1:(-1,)} and source["types"] == ()


def bind(img, a, row, source, observed):
    """Diagnostic placement only. The candidates always point to unplaced ELF bytes."""
    out, links = bytearray(source), []
    assert [r["offset"] for r in row["relocations"]] == list(observed)
    for r, info in zip(row["relocations"], row["roles"], strict=True):
        at = r["offset"]
        kind, actual = observed[at]
        assert r == dict(offset=at, width=4, kind=kind, addend=-4)
        role = info["role"]
        dst = DEST[role]
        assert actual == dst, (hex(a), hex(at), role, hex(actual), hex(dst))
        assert source[at:at+4] == bytes(4)
        struct.pack_into("<i",out,at,dst+r["addend"]-(a+at))
        entry = dict(offset=at,role=role,destination=dst)
        if role in GOT:
            entry["relative_target"] = GOT[role]
        if kind == 4 and role != "_Unwind_Resume":
            entry["target_helper_length"] = img.fdes[dst]["end"] - dst
        links.append(entry)
    return bytes(out), links


def controls(source, target, relas, placed, original, frame):
    spans = tuple((r["offset"],4) for r in relas)
    mask = {i+j for i,n in spans for j in range(n)}
    assert uw.same_code(source, spans, target) and placed == target
    assert not uw.same_code(source[:-1],spans,target)
    assert not uw.same_code(source,spans,target[:-1])
    for k in range(LENGTH):
        edited = bytearray(target)
        edited[k] ^= 1
        assert uw.same_code(source,spans,edited) == (k in mask)
        assert edited != placed
    for k,(off,_) in enumerate(spans):
        assert not uw.same_code(source,spans[:k]+spans[k+1:],target)
        moved = bytearray(placed)
        struct.pack_into("<i",moved,off,struct.unpack_from("<i",moved,off)[0]+1)
        assert moved != target
    frame_changes = 0
    for key in ("cie","cfa","lsda"):
        for i in range(len(frame[key])):
            edited = bytearray(frame[key])
            edited[i] ^= 1
            assert uw.differences(original,dict(frame,**{key:bytes(edited)})) == [key]
            frame_changes += 1
    assert uw.differences(original,dict(frame,range=LENGTH-1)) == ["range"]
    assert uw.differences(original,dict(frame,personality="other")) == ["personality"]
    return dict(fixed_byte_flips_rejected=LENGTH-len(mask),
                masked_flips_rejected_by_binding=len(mask), removed_relocations=len(spans),
                shifted_destinations=len(spans), truncated_inputs=2,
                unwind_flips_rejected=frame_changes, unwind_metadata_rejections=2)


def record(img, a, pair, control, words):
    name = ROUTES[a][0]
    target = body(img,a)
    assert len(target) == LENGTH
    ins = decode(img,a)
    frame = img.frame(a)
    source,row = object_row(pair,name,words)
    frames(row["source_frame"],frame)
    observed = target_operands(ins)
    comparison = bp.compare(source,target,row["relocations"])
    assert comparison["relocation_qualified"] and not comparison["raw_equal"]
    assert comparison["raw_equal_bytes"] == 2355
    assert comparison["equal_non_relocation_bytes"] == 2346
    placed,links = bind(img,a,row,source,observed)
    mutations = controls(source,target,row["relocations"],placed,row["source_frame"],frame)
    wrong,negative = object_row(control,name,words)
    assert row["relocations"] == negative["relocations"]
    assert row["roles"] == negative["roles"]
    frames(negative["source_frame"],frame)
    negative["comparison"] = bp.compare(wrong,target,negative["relocations"])
    bad = negative["comparison"]["non_relocation_difference_offsets"]
    assert bad == list(range(0x86A, 0x875))
    assert not negative["comparison"]["relocation_qualified"]
    return dict(start=a, end=a+LENGTH, target_body_sha256=sha(target),
                target_frame=frame, instructions=len(ins), branch_edges=local_cfg(ins),
                caller=caller(img,a), observed=anchors(ins,a), comparison=comparison,
                placement_sha256=sha(placed), bindings=links, controls=mutations,
                swapped=negative, **row)


def compare_layouts(img, rows, elf):
    """Only state offsets change in the unplaced text. The call symbols also matter."""
    left,right = rows
    fields = []
    x,y = (decode(img,r["start"]) for r in rows)
    assert list(x) == list(y)
    one,two = (elf[r["source_offset"]:r["source_offset"]+LENGTH] for r in rows)
    for off,i in x.items():
        j = y[off]
        assert i.mnemonic == j.mnemonic
        if one[off:off+i.size] == two[off:off+i.size]:
            continue
        if i.mnemonic == "add":
            assert i.imm_size == j.imm_size == 4 and i.op_str.startswith("r12, ")
            k = i.imm_offset
        else:
            assert i.disp_size == j.disp_size == 4 and "rip" not in i.op_str
            k = i.disp_offset
        at = off+k
        wide, narrow = (struct.unpack_from("<I",v,at)[0] for v in (one,two))
        assert wide - narrow == 0xB70
        assert one[off:at] == two[off:at] and one[at+4:off+i.size] == two[at+4:off+i.size]
        fields.append(dict(instruction_offset=off, operand_offset=at, timed=narrow, recording=wide))
    calls = [x["offset"] for x,y in zip(left["bindings"],right["bindings"],strict=True)
             if x["destination"] != y["destination"]]
    assert len(fields) == 14 and calls == [0x84,0x100,0x404,0x5B6,0x5E6]
    assert left["branch_edges"] == right["branch_edges"]
    return dict(state_operands=fields, distinct_call_operands=calls)


def document(img, raw, control):
    excluded = direct_xrefs(img)
    words = data_words(img)
    pair, swapped = uw.Object(raw), uw.Object(control)
    rows = [record(img,a,pair,swapped,words) for a in ROUTES]
    return dict(target=uw.TARGET, sha256=SHA, source_commit=BASE, source="pair.bin",
                source_sha256=sha(raw), swapped_source="swapped.bin", swapped_sha256=sha(control),
                excluded=excluded, words=words, classifier=classifier(img), imports=external_refs(img),
                layouts=compare_layouts(img,rows,raw), records=rows)


def shard(doc):
    entries = []
    path = str(PACKET/RECORDS)
    for index,row in enumerate(doc["records"]):
        a = row["start"]
        name,worker,_ = ROUTES[a]
        entries.append(dict(
            id=f"node115-abci-action-precheck-{a:x}",
            label=f"ABCI {name} worker action and named-account precheck (0x{a:x})",
            component="abci", target="node115", start=a, end=row["end"],
            target_body_sha256=row["target_body_sha256"], evidence=path,
            source=dict(path=str(PACKET/"pair.bin"),encoding="binary",
                        offset=row["source_offset"],body_sha256=row["source_body_sha256"]),
            source_kind="first-party clean-room rebuild",
            boundary_basis=f"Complete #115 .text FDE called by worker 0x{worker:x}, "
                           "rustc 1.95.0 STT_FUNC, matching unwind and genuine ELF RELA fields",
            relocations=dict(path=path,pointer=["records",index,"relocations"])))
    return dict(schema_version=1,windows=entries)


def check_candidate(proposal):
    """Validate in an isolated directory without modifying the repository registry."""
    proposal = dict(proposal)
    paths = {w["source"]["path"] for w in proposal["windows"]}
    paths.update(w["evidence"] for w in proposal["windows"])
    proposal["evidence_sha256"] = {p:sha((ROOT/p).read_bytes()) for p in paths}
    proposal["targets"] = {"node115":{"path":uw.TARGET,"sha256":SHA}}
    with tempfile.TemporaryDirectory(dir=ROOT/"work") as tmp:
        workspace = Path(tmp)
        for name in paths | {uw.TARGET, "provenance/artifacts.json"}:
            path = workspace/name
            path.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT/name,path)
        (workspace/"registry.json").write_text(wire(proposal), encoding="utf-8")
        summary = bp.load_coverage(workspace,"registry.json",[dict(id="abci",artifact="node115")])
        stats = summary["totals"]["node115"]
        assert stats["relocation_qualified_windows"] == 2 and stats["bytes"] == 4900
        return stats


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--build",nargs=2,type=Path)
    ap.add_argument("--write",action="store_true")
    ap.add_argument("--candidate",type=Path)
    opts = ap.parse_args()
    if not __debug__:
        raise RuntimeError("Verification requires enabled Python assertions")
    assert uw.SHA256 == SHA
    img = uw.load_target()
    files = ("pair.bin","swapped.bin")
    if opts.build:
        left,right = opts.build
        objects = []
        for name in ("pair.o","swap.o"):
            assert not (left/name).samefile(right/name)
            data = (left/name).read_bytes()
            assert data == (right/name).read_bytes()
            objects.append(data)
        for work in opts.build:
            assert "9 passed; 0 failed" in (work/"tests.log").read_text(encoding="utf-8")
            assert "LLVM version: 22.1.2" in (work/"compiler.txt").read_text(encoding="utf-8")
        assert (left/"compiler.txt").read_bytes() == (right/"compiler.txt").read_bytes()
        print("Two independent builds agree on both complete compiler objects and pass nine tests each")
    else:
        assert not opts.write
        objects = [(HERE/n).read_bytes() for n in files]
    doc = document(img,*objects)
    for name,content in zip((*files,RECORDS),(*objects,wire(doc).encode()),strict=True):
        f = HERE/name
        if opts.write:
            f.write_bytes(content)
        assert f.read_bytes() == content, name
    print("Linux x86-64 node #115",SHA)
    print("Unplaced compiler object",doc["source_sha256"])
    print("Reversed singleton equality",doc["swapped_sha256"])
    for r in doc["records"]:
        c = r["comparison"]
        print(hex(r["start"]),hex(r["end"]),r["source_symbol"],"caller",hex(r["caller"]["call"]),
              c["bytes"],"bytes,",c["raw_equal_bytes"],"raw equal,",c["equal_non_relocation_bytes"],
              "fixed equal,",len(r["relocations"]),"RELAs,",r["instructions"],"instructions,",
              len(r["branch_edges"]),"local jumps, full CFI and LSDA equal")
        print("Rejected",r["controls"])
        print("Swapped mismatches",r["swapped"]["comparison"]["non_relocation_difference_offsets"])
    print(len(doc["layouts"]["state_operands"]),"state offsets shift by 0xb70, five call sites change destination")
    if opts.candidate:
        proposal = shard(doc)
        print("Isolated registry",check_candidate(proposal))
        opts.candidate.write_text(wire(proposal), encoding="utf-8")
        print("Proposal",sha(opts.candidate.read_bytes()))


if __name__ == "__main__":
    main()
