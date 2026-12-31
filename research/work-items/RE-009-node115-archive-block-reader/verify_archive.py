"""RE-009. Link the MessagePack envelope to both node #115 block readers."""
import argparse
from copy import copy
import json
from pathlib import Path
import re
import subprocess
import sys

import capstone as cs

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent / name) for name in (
    "RE-009-node115-block-table-keys", "RE-009-node115-rocksdb-checkpoint-properties")]
from verify_keys import check
from verify_properties import Object, SHA256, at, caption, compare, load_image, relative, require, sha, signed

DECODE, VALUE, FIELDS = 0x26985d0, 0x1968f20, 0x1843ad0
VARIANT, BYTES, STRING = 0x18c10c0, 0x22dc350, 0x22dc420
NAMES = [b"block", b"receipts", b"system_txs", b"read_precompile_calls", b"highest_precompile_address"]
DUPLICATES = [0x196b890, 0x196b944, 0x196b99a, 0x196b9ed, 0x196b8ee]
LITERALS = [0x5ca762, 0x459188, 0x5ca767, 0x5ca771, 0x5ca786]
HANDLERS = [0x1969724, 0x19699dc, 0x19697f1, 0x19698b2, 0x1969792, 0x1969aa7]
CALLS = {
    0x2698fc4: DECODE, 0x2698337: DECODE, 0x2698618: VALUE,
    0x196a002: FIELDS, 0x196a139: FIELDS,
    0x196973d: 0x17b82e0, 0x1969a01: 0x1a3cfa0, 0x1969813: 0x196d300,
    0x19698d8: 0x18c9bc0, 0x196a335: 0x1b772a0, 0x1969ab7: 0x19ccaf0,
    0x19690f4: 0x17b82e0, 0x196a54e: 0x1a3cfa0, 0x196ae60: 0x196d300,
    0x196a5f8: 0x18c9bc0, 0x196b247: 0x22a59a0, 0x22a5a48: 0x1b772a0,
    0x196a8c0: 0x17fbb40, 0x196a49e: 0x17fbb40, 0x196b44b: 0x17fbb40,
    0x17b83d8: VARIANT, 0x17b84bc: VARIANT,
    0x18c14d5: BYTES, 0x18c155f: BYTES, 0x18c1581: STRING,
}
FACTS = {
    0x2698605: "mov word ptr [rsp + 0x42], 0x20",
    0x269861d: "cmp dword ptr [rsp + 0x78], 2",
    0x2698622: "jne 0x26986df",
    0x26986e4: "mov edx, 0x3e0",
    0x269870b: "mov qword ptr [rbx + 8], 4",
    0x2698713: "mov qword ptr [rbx], 2",
    0x1968f98: "cmp al, 0x90",
    0x1968f9c: "and al, 0xf",
    0x1968fa0: "jmp 0x1969038",
    0x1968fa5: "cmp al, 0xa0",
    0x1968fa9: "and al, 0xf",
    0x1968fad: "jmp 0x19690c0",
    0x196904a: "dec ax",
    0x1969052: "je 0x196a40e",
    0x19690d2: "dec ax",
    0x19690da: "je 0x196a40e",
    0x19691af: "rol dx, 8",
    0x19691c3: "jmp 0x196903c",
    0x19691e5: "bswap r12d",
    0x19691f0: "jmp 0x196903c",
    0x196922a: "bswap r12d",
    0x1969235: "jmp 0x19690c4",
    0x1969276: "rol dx, 8",
    0x196928a: "jmp 0x19690c4",
    0x196970c: "movzx eax, byte ptr [rsp + 0x611]",
    0x196971b: "movsxd rax, dword ptr [rcx + rax*4]",
    0x1969722: "jmp rax",
    0x196972c: "jne 0x196b890",
    0x19699f6: "jne 0x196b944",
    0x1969808: "jne 0x196b99a",
    0x19698ca: "jne 0x196b9ed",
    0x19697a3: "jne 0x196b8ee",
    0x196a31d: "cmp al, 0xc0",
    0x196a31f: "je 0x19695ec",
    0x19695ec: "mov dword ptr [rsp + 0x2c], 0",
    0x196a4cc: "cmp dword ptr [rsp + 0xd80], 2",
    0x196a4df: "jmp 0x1969307",
    0x196931e: "mov qword ptr [rsp + 0x18a8], 5",
    0x196a726: "cmp qword ptr [rsp + 0xe8], r15",
    0x196a72e: "jne 0x196a942",
    0x196a743: "mov qword ptr [rsp + 0x18a8], 8",
    0x196a980: "cmp r13, r15",
    0x196a988: "cmovne rdx, qword ptr [rsp + 0x98]",
    0x196a991: "cmove r13, rax",
    0x196a99d: "cmove rsi, rax",
    0x196a9ad: "cmp r12, qword ptr [rsp + 0x88]",
    0x196a9b5: "cmove r12, rax",
    0x196a9dd: "cmp byte ptr [rsp + 0x2c], 2",
    0x196aa00: "jne 0x196aa0c",
    0x196aa02: "mov dword ptr [rsp + 0x2c], 0",
    0x19690e3: "je 0x196a8a8",
    0x196a8be: "xor esi, esi",
    0x196a479: "cmp r12d, 1",
    0x196a499: "mov esi, 1",
    0x196a5ad: "cmp r12d, 2",
    0x196a5b7: "xor eax, eax",
    0x196ae75: "lea eax, [r12 - 3]",
    0x196aeb7: "test eax, eax",
    0x196aeb9: "jne 0x196a5e4",
    0x196b1ce: "dec dword ptr [rsp + 0x20]",
    0x196b231: "cmp dword ptr [rsp + 0x20], 0",
    0x196b236: "je 0x196b430",
    0x196b446: "mov esi, 4",
    0x196b2a6: "cmp dl, 2",
    0x196b2a9: "je 0x196b430",
    0x196b388: "dec ebp",
    0x196b3f1: "test ebp, ebp",
    0x196b3f3: "je 0x196b852",
    0x196b402: "mov byte ptr [rsp + 0x9a8], 4",
    0x196b862: "mov edx, 0x3e0",
    0x22a5a26: "cmp al, 0xc0",
    0x22a5a2a: "mov word ptr [rbx], 9",
    0x17b83be: "cmp eax, 1",
    0x22dc35c: "cmp rdx, 7",
    0x22dc38b: "mov byte ptr [rax], 9",
    0x1843d6f: "mov al, 5",
    0x1843d74: "mov byte ptr [rdi], 9",
}


def jump(image, table, idx):
    return table + signed(at(image, table + idx*4, 4))


def inspect(image, slots, decoder):
    for site, va in CALLS.items():
        require(relative(image, site, b"\xe8") == va, f"call {site:#x}")
    for site, expected in FACTS.items():
        i = next(decoder.disasm(at(image, site, 15), site), None)
        require(i and i.mnemonic+" "+i.op_str == expected, f"field or branch {site:#x}")
    for site, opcode, table in [
        (0x1968fc3, b"\x48\x8d\x0d", 0x4eb014), (0x1969714, b"\x48\x8d\x0d", 0x4eb7bc),
        (0x196a04b, b"\x48\x8d\x15", 0x4eb764), (0x1843adc, b"\x48\x8d\x05", 0x4ac208),
        (0x196a483, b"\x48\x8d\x15", 0x641ef90), (0x196b430, b"\x48\x8d\x15", 0x641ef90),
    ]:
        require(relative(image, site, opcode) == table, "dispatch base")
    require([jump(image,0x4eb014,i) for i in range(0xdc,0xe0)] ==
            [0x1969261,0x196920d,0x1969196,0x19691c8], "array16/32 and map16/32")
    require([jump(image,0x4eb7bc,i) for i in range(6)] == HANDLERS, "field handlers")
    expected = b"struct EvmArchiveBlock with 5 elements"
    require(int.from_bytes(at(image,0x641ef98,8),"little") == len(expected) and
            at(image,slots[0x641ef90],len(expected)) == expected, "arity diagnostic")
    for site, name, addr in zip(DUPLICATES,NAMES,LITERALS):
        require(relative(image,site,b"\x48\x8d\x05") == addr and
                at(image,addr,len(name)) == name, "duplicate field name")
    for site, addr in [(0x196930f,0x5ca762),(0x196a734,0x459188)]:
        require(relative(image,site,b"\x48\x8d\x05") == addr, "missing required field")
    for i, b in enumerate(b"Reth115"):
        ins = next(decoder.disasm(at(image,0x22dc362+6*i-(i>0),8),0x22dc362+6*i-(i>0)),None)
        require(ins and ins.mnemonic == "cmp" and ins.op_str.endswith(f", {b:#x}"), "block variant")


def sources(directory):
    deps = directory/"release/deps"
    binary = deps.parent/"archive-block-reader"
    stem, = [p.name for p in deps.glob("archive_block_reader-*") if p.samefile(binary)]
    live = {l.split()[-1] for l in subprocess.check_output(
        ["nm","--defined-only",binary],text=True).splitlines() if l.split()}
    found = {}
    for path in sorted(deps.glob(stem+".*.o")):
        if not any(x in path.name for x in [".archive_block_reader.", ".node115_archive_block-"]):
            continue
        data = path.read_bytes()
        if not data.startswith(b"\x7fELF"):
            continue
        obj = Object(data)
        for sec, (name,_,_) in obj.functions.items():
            if name not in live or "__FieldVisitor" not in name:
                continue
            for va, ty, method in [(FIELDS,"EvmArchiveBlock","visit_bytes"),
                                   (BYTES,"EvmBlockWire","visit_bytes"),(STRING,"EvmBlockWire","visit_str")]:
                if ty in name and method+"17" in name:
                    require(va not in found, "ambiguous visitor")
                    found[va] = obj, sec
    require(set(found) == {FIELDS,BYTES,STRING}, "missing field visitor")
    return found


def jump_table(image, obj, sec):
    # The relocation in the code references a table in a separate section.
    # Every PC32 table entry must lead to the same offset in the same FUNC.
    (off,kind,add,(_,key,pos)), = obj.edges(sec)
    require((off,kind,add,pos)==(15,2,-4,0) and len(obj.data[key]) == 88, "table extent")
    rows = []
    for i, (off,kind,add,(_,body,base)) in enumerate(obj.edges(key)):
        require(off == i*4 and kind == 2 and body == sec, "table entry reference")
        va = jump(image,0x4ac208,i)
        require(va == FIELDS+base+add-off, "field dispatch discrepancy")
        rows.append(dict(length=5+i, offset=off, kind=kind, addend=add, destination=va))
    require(len(rows) == 22, "partial table")
    return rows


def verify(image, directory):
    check(image)
    slots = image.relative()
    decoder = cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64)
    inspect(image,slots,decoder)
    funcs = sources(directory)
    table = jump_table(image,*funcs[FIELDS])
    inventory = []
    ins = {}
    sites = CALLS.keys() | FACTS.keys() | set(DUPLICATES)
    for va in sorted({image.fde(site)[0] for site in sites} | funcs.keys()):
        _,end = image.exact_fde(va)
        code = at(image,va,end-va)
        decoded = list(decoder.disasm(code,va))
        require(sum(i.size for i in decoded)==len(code), "partial disassembly")
        ins.update((i.address,i) for i in decoded)
        inventory.append(dict(start=va,end=end,sha256=sha(code),instructions=len(decoded)))
    require(sites <= ins.keys() and set(HANDLERS) <= ins.keys() and
            all(row["destination"] in ins for row in table), "interior instruction")
    # Recover the byte comparisons in each known length arm independently
    # of the separate duplicate-field strings.
    for tag,name in enumerate(NAMES):
        start = table[len(name)-5]["destination"]
        cursor = start
        literals = []
        for _ in range(len(name)*2+2):
            i = ins[cursor]
            cursor += i.size
            if i.mnemonic == "cmp":
                literals.append(int(i.op_str.split(", ")[1],0))
            if len(literals) == len(name):
                break
        require(bytes(literals)==name, f"identifier {tag}")
    changed = copy(image)
    changed.blob = bytearray(image.blob)
    probes = list(FACTS) + [v+1 for v in CALLS] + LITERALS + [0x4eb7bc+4*i for i in range(6)]
    for addr in probes+[0x4ac208+4*i for i in range(22)]:
        off = image.offset(addr)
        changed.blob[off] ^= 1
        try:
            if addr in probes:
                inspect(changed,slots,decoder)
            else:
                jump_table(changed,*funcs[FIELDS])
        except ValueError:
            pass
        else:
            raise ValueError(f"undetected mutation {addr:#x}")
        changed.blob[off] ^= 1
    print(len(inventory),"complete FDEs,",len(probes)+22,"instruction, name and table changes rejected")

    rows = []
    rebuilt = bytearray()
    for va in [FIELDS, BYTES, STRING]:
        obj, sec = funcs[va]
        name,code,rels = obj.functions[sec]
        _,end = image.exact_fde(va)
        target = at(image,va,end-va)
        masks = [dict(offset=n,kind=k,addend=a) for n,k,a in rels]
        result = compare(code,target,masks) if len(code)==len(target) else None
        bindings = []
        for n,k,a,(label,key,pos) in obj.edges(sec):
            row = dict(offset=n,symbol=caption(label))
            bindings.append(row)
            if va == BYTES:
                continue
            dest = va+n+4+signed(target,n)
            row["destination"] = dest
            if va == FIELDS:
                require(dest==0x4ac208, "field table")
            elif k == 4:
                require((n,a,dest)==(50,-4,0x17fbba0) and "unknown_variant" in label, "error call")
            else:
                require((n,k,a,dest)==(36,2,-4,0x642d0b8), "variant list")
                (_,_,add,(_,section,base)), = obj.edges(key)
                require(obj.data[key][pos+8:pos+16] == at(image,dest+8,8) == (7).to_bytes(8,"little")
                        and obj.data[section][base+add:base+add+7] == at(image,slots[dest],7) == b"Reth115",
                        "variant label or length")
        if va == BYTES:
            require(len(code)==200 and len(target)==203, "revisit variant comparison")
        else:
            require(result and result["relocation_qualified"], "changed field comparison")
            corrupt = bytearray(code)
            corrupt[0] ^= 1
            require(not compare(corrupt,target,masks)["relocation_qualified"], "entry control")
        rows.append(dict(start=va,end=end,symbol=caption(name),source_offset=len(rebuilt),
                         target_hex=target.hex(),target_body_sha256=sha(target),source_size=len(code),
                         source_body_sha256=sha(code),comparison=result,relocations=masks,bindings=bindings))
        rebuilt.extend(code)
        print(hex(va),len(code),len(target),result and result["raw_equal_bytes"])
    return dict(target_sha256=SHA256, inventory=inventory, table=table, records=rows,
                windows=[dict(start=FIELDS,end=image.exact_fde(FIELDS)[1])]), rebuilt.hex()+"\n"


def same_export(saved, fresh):
    # The probe's first-party crates are path dependencies outside this packet's
    # workspace, so Cargo hashes their absolute checkout path into crate metadata.
    # Legacy symbol hashes (17h<16 hex>E) and ThinLTO .llvm.<N> suffixes therefore
    # differ between clones; every other byte must match.
    def stable(text):
        return re.sub(r"17h[0-9a-f]{16}E", "17hE", re.sub(r"\.llvm\.[0-9]+", ".llvm", text))
    return stable(saved) == stable(fresh)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("directory",type=Path)
    parser.add_argument("--write",action="store_true")
    args = parser.parse_args()
    print(SHA256,"Capstone",cs.__version__)
    report,raw = verify(load_image(),args.directory)
    for path,data in [(HERE/"records.json",json.dumps(report,indent=2, sort_keys=True)+"\n"),(HERE/"rebuilt.hex",raw)]:
        if args.write and not same_export(path.read_text(),data):
            path.write_text(data)
        require(same_export(path.read_text(),data),path.name)
