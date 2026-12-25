"""Rebuild the #115 grouped Locus visitor and its Rayon zip callback offline."""
import argparse
import csv
import json
from pathlib import Path
import struct
import tempfile

from capstone.x86_const import X86_OP_MEM, X86_REG_RDI, X86_REG_RIP, X86_REG_RSP
from build import HERE, CAPTURES, MODELS, a, compile_model, inputs, prepare, require, sha, uw
from byte_progress import compare_data

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
LOCUS, CALLBACK, BRIDGE, FOLD = 0x3d2a000, 0x3ddbda0, 0x3ebe3f0, 0x457ccb0
TLS, REGISTRY = 0x5bbd780, 0x64e4e70
PARENTS = {0x2b7f5b0: 0x644b2d0, 0x54423c0: 0x64a8160}
GROUPS = {
    "locus": (LOCUS, 0x3d29f50, 16), "context": (0x43037c0, 0x4303730, 13),
    "spot": (0x3bca370, 0x3bca2d0, 14), "meta": (0x3d1cac0, 0x3bca2d0, 14),
    "child": (0x3b84370, 0x3b842a0, 21), "fees": (0x3d24e80, 0x3d24e00, 10),
}
CALLBACK_ROLE = "with_producer..CallbackB"
BRIDGE_ROLE = "bridge_producer_consumer6helper"
DROP_ROLE = "drop_in_place$LT$core..option..Option$LT$parallel..snapshot_root..SnapshotRoot"
ROOT = f"research/work-items/{HERE.name}"
RECORDS = ROOT + "/records.json"
SHARD = "abci-locus-parallel.json"


def decode_fields(t):
    rows = {name: [] for name in GROUPS}
    tables = {}
    for row in csv.DictReader((HERE / "fields.tsv").read_text().splitlines(), delimiter="\t"):
        parts = rows[row["group"]]
        desc = int(row["descriptor"], 16)
        require(len(parts) == int(row["ordinal"]), "field order")
        parts.append((int(row["offset"], 16), desc))
        table = dict(tag=row["tag"], **{k: int(row[k], 0) for k in ("size", "align", "drop", "visit", "init")})
        require(tables.setdefault(desc, table) == table, "descriptor reuse")
    for address in PARENTS.values():
        tables[address] = dict(tag="locus", size=128, align=8, drop=0, visit=LOCUS, init=0x3d29f50)

    for name, (va, _, count) in GROUPS.items():
        # Recover the ordered pointer/descriptor pairs, including repeated tables.
        regs, slots = {X86_REG_RDI: 0}, {}
        for insn in t.disassemble(va, t.body(va)):
            if insn.mnemonic == "cmp":
                break
            if insn.mnemonic == "add":
                dst, src = insn.operands
                regs[dst.reg] += src.imm
            if insn.mnemonic in ("mov", "lea"):
                dst, src = insn.operands
                if src.type == X86_OP_MEM:
                    base = src.mem.base
                    if base == X86_REG_RIP:
                        regs[dst.reg] = insn.address + insn.size + src.mem.disp
                    else:
                        require(base == X86_REG_RDI and insn.mnemonic == ("mov" if name=="locus" else "lea"),
                                "distinguish capture loads from member addresses")
                        regs[dst.reg] = src.mem.disp
                elif dst.type == X86_OP_MEM:
                    require(dst.mem.base == X86_REG_RSP and dst.size == 8, "pair word")
                    slots[dst.mem.disp] = regs[src.reg]
        start = min(slots)
        require(sorted(slots) == list(range(start, start+16*count, 8)), name+" stack coverage")
        actual = [(slots[start+16*i], slots[start+16*i+8]) for i in range(count)]
        require(rows[name] == actual, name+" receiver order")

    for item in csv.DictReader(CAPTURES.read_text().splitlines(), delimiter="\t"):
        path = item["path"].split(".")
        tag = "locus" if len(path) == 2 else "context"
        off, desc = rows[tag][int(path[-1])]
        require(desc == int(item["descriptor"], 16) and tables[desc]["visit"] == int(item["visit"], 16)
                and tables[desc]["init"] == int(item["create"], 16), item["path"])
        if tag == "context":
            require(off == int(item["compact_offset"], 16), "Context offset")
    for caller, desc in PARENTS.items():
        edges = a.refs(t, caller, t.body(caller))
        require([(i.address, d) for i,d in edges.values()][0] == (caller+12, desc), "Locus owner")
    require({k-24 for k,v in t.relative.items() if v == LOCUS} == set(PARENTS.values()), "Locus descriptors")
    return rows, tables


def check_table(t, fn, k, desc, spec, defs, dynamic):
    kind, index, add = fn.relocations[k]
    require((kind, add) == (2, -4), "descriptor PC32")
    elf = fn.elf
    _, _, sec, pos, _ = elf.syms[index]
    data = elf.section(sec)[pos:pos+40]
    require(t.section(desc)["name"] == ".data.rel.ro" and data == t.read(desc, 40)
            and data == struct.pack("<5Q", 0, spec["size"], spec["align"], 0, 0), "descriptor layout")
    native = {24: spec["visit"], 32: spec["init"]}
    if spec["drop"]:
        native[0] = spec["drop"]
    slots = {o-pos: r for o,r in elf.relocations(sec).items() if pos <= o < pos+40}
    fields = [dict(offset=o, width=8, kind=8, addend=dest) for o,dest in sorted(native.items())]
    require(set(slots) == set(native), "method set")
    metric = compare_data(data, t.read(desc,40), fields, dynamic, desc)
    tag = spec["tag"]
    for off, (kind, idx, addend) in slots.items():
        name = elf.symbol(idx)
        require(kind == 1 and addend == 0, "absolute function slot")
        if off == 0:
            require("drop_in_place" in name, "drop slot")
        elif tag in GROUPS:
            symbol = ("visit_" if off == 24 else "init_") + tag
            require(defs[name] == defs[symbol] and native[off] == GROUPS[tag][off//8-3], symbol)
        if tag.isdecimal():
            # The opaque boundary keeps an observable typed token. Checking the
            # immediate rejects same-layout, different-method substitutions.
            target = defs[name]
            op, callback = {0: ("edi", "release_leaf"), 24: ("edi", "apply_leaf"),
                            32: ("esi", "empty_leaf")}[off]
            calls = list(target.relocations)
            require(len(calls) == 1 and target.symbol(calls[0]) == callback, name)
            insns = t.disassemble(0, target.code)
            moves = [i for i in insns if i.mnemonic == "mov" and i.op_str.startswith(op + ", ")]
            require(len(moves) == 1 and moves[0].operands[1].imm == int(tag), "leaf token")
    return data, dict(address=desc, tag=tag, relocations=fields, comparison=metric,
                      target_body_sha256=sha(data), methods={str(k):sha(t.body(v)) for k,v in native.items()})


def check_code(t, image, va, fn, expected):
    native = t.body(va)
    fields = fn.fields()
    metric = a.compare(fn.code, native, fields)
    require(metric["relocation_qualified"], hex(va)+" fixed bytes")
    insns = a.refs(t, va, native)
    require(sorted(insns) == list(fn.relocations), "all operands")
    placed = bytearray(fn.code)
    bindings = []
    for (offset, (kind, _, add)), (dest, relocation, token) in zip(fn.relocations.items(), expected, strict=True):
        require((kind, add)==(relocation,-4) and insns[offset][1] == dest, str((hex(va), offset, hex(dest))))
        require(token in fn.symbol(offset) and fn.code[offset:offset+4] == bytes(4), token)
        struct.pack_into("<i", placed, offset, dest + add - va - offset)
        bindings.append(dict(offset=offset, dest=hex(dest), role=token or "descriptor"))
        changed = bytearray(native)
        changed[offset] ^= 1
        require(a.compare(fn.code, changed, fields)["relocation_qualified"] and
                a.refs(t,va,changed)[offset][1] != dest, "operand redirect")
    require(placed == native, "placement")
    require(not a.compare(bytes([fn.code[0]^1])+fn.code[1:], native, fields)["relocation_qualified"], "opcode")
    source, target = fn.frame(), image.frame(va)
    gaps = uw.differences(source, target)
    require(set(gaps) <= {"cfa"} and uw.trimmed(source["cfa"]) == uw.trimmed(target["cfa"]), str(gaps))
    require("range" in uw.differences(dict(source, range=len(native)-1), target), "extent")
    return dict(start=va, end=va+fn.length, fde=hex(t.fdes[va]["fde"]), source_body_sha256=sha(fn.code),
                target_body_sha256=sha(native), relocations=fields, bindings=bindings, comparison=metric,
                object_frame=source, target_frame=target, unwind_differences=gaps)


def rejected(fn):
    return dict(length=fn.length, object_hex=fn.code.hex(), relocations=fn.fields())


def require_controls(t, fields, root, cmd):
    one = compile_model(root, cmd, "fields", omit=True)["visit_locus"]
    swapped = compile_model(root, cmd, "fields", swapped=True)["visit_context"]
    require(one.length != len(t.body(LOCUS)), "single arity inlining")
    native = t.body(GROUPS["context"][0])
    require(swapped.length == len(native) and swapped.fields() == fields["visit_context"].fields(), "swap shape")
    cmp = a.compare(swapped.code, native, swapped.fields())
    require(not cmp["relocation_qualified"], "next_oid/lid interchange")
    return dict(only_16=rejected(one), swapped_context=dict(**rejected(swapped), comparison=cmp))


def peers(t, fn, va):
    peers = [v for v,r in t.fdes.items() if r["end"]-v == fn.length]
    hits = [v for v in peers if a.compare(fn.code, t.body(v), fn.fields())["relocation_qualified"]]
    links = [d for _,d in a.refs(t,va,t.body(va)).values()]
    exact = [v for v in hits if [d for _,d in a.refs(t,v,t.body(v)).values()] == links]
    require(exact == [va], "ambiguous binding")
    return dict(equal_length=len(peers), equal_fixed=list(map(hex, hits)), bound=list(map(hex, exact)))


def measure(t, image, fields, rayon, rows, specs, dynamic):
    compared, witnesses, negative, descriptors = {}, {}, {}, {}
    aux = bytearray()
    def witness(name, fn, rec):
        witnesses[name] = dict(**rec, offset=len(aux))
        aux.extend(fn.code)

    def table(fn,k,desc):
        data, result = check_table(t, fn, k, desc, specs[desc], fields, dynamic)
        require(descriptors.setdefault(desc,(data,result)) == (data,result), "repeated descriptor")

    top = fields["visit_locus"]
    outer = fields["as_input"]
    off, = outer.relocations
    for desc in PARENTS.values():
        table(outer, off, desc)

    require(a.imports(t)[a.RESUME] == "_Unwind_Resume", "resume import")
    require((t.relative[0x64df480], t.relative[0x64df498]) == (0x6355830,0x141e264), "allocator slots")
    cleanup = [(a.DROP,4,DROP_ROLE), (a.RESUME,4,"_Unwind_Resume")]
    alloc = [(0x64df480,9,"malloc"), (0x64df498,9,"raw_vec12handle_error")]
    for name, (va, init, _) in GROUPS.items():
        visit = fields["visit_"+name]
        types = list(dict.fromkeys(d for _, d in rows[name]))
        for k, desc in zip(visit.relocations, types):
            table(visit,k,desc)
        expected = [(desc,2,"") for desc in types]
        expected.extend([(CALLBACK,4,CALLBACK_ROLE)] if va == LOCUS else cleanup)
        record = check_code(t, image, va, visit, expected)
        if va == LOCUS:
            compared[LOCUS] = (visit, record)
        else:
            witness("visit_"+name, visit, record)
        constructor = rayon["init_"+name]
        witness("init_"+name, constructor, check_code(t, image, init, constructor, alloc))
        # Neither build is presented as a match for the entire tree.
        negative["rayon_visit_"+name] = rejected(rayon["visit_"+name])
        negative["fields_init_"+name] = rejected(fields["init_"+name])
    require(descriptors.keys() == specs.keys(), "missing receiver")

    # Both child slots have the same size, alignment and method addresses.
    # Exchanging them must still fail the typed operand check.
    child = fields["visit_child"]
    first = min(child.relocations)
    try:
        table(child, first, 0x64743f8)
    except ValueError as error:
        require(str(error) == "leaf token", "wrong descriptor rejection")
    else:
        raise ValueError("accepted alternate child table")

    # Follow actual symbols in each compilation before using the #115 addresses.
    cb = top.symbol(1302)
    require("rayon..iter..zip..Zip" in cb and CALLBACK_ROLE in cb and "8callback" in cb, "Rayon CallbackB")
    parent = rayon["visit_locus"]
    require(parent.symbol(max(parent.relocations)) == cb, "same producer callback in both builds")
    launch = rayon[cb]
    tls = rayon[launch.symbol(37)]
    global_registry = rayon[launch.symbol(59)]
    bridge = rayon[launch.symbol(132)]
    fold = rayon[bridge.symbol(156)]
    require(t.relative[REGISTRY] == 0x5bbc210, "global registry slot")
    require(bridge.symbol(193) == launch.symbol(37) and bridge.symbol(229) == launch.symbol(59),
            "dispatcher and callback must use the same worker and registry")
    require("WORKER_THREAD_STATE" in tls.symbol(5) and tls.symbol(13) == "__tls_get_addr" and
            tls.relocations[5][0] == 19, "worker TLS")
    require([i.op_str for i in t.disassemble(TLS, t.body(TLS))] ==
            ["rax, qword ptr fs:[0]", "rax, [rax - 0x488]", ""], "target TLS")
    registry_cmp = a.compare(global_registry.code, t.body(0x5bbc210), global_registry.fields())
    require(registry_cmp["relocation_qualified"], "global registry")
    witness("global_registry", global_registry, dict(start=0x5bbc210, comparison=registry_cmp,
            relocations=global_registry.fields(), source_body_sha256=sha(global_registry.code),
            target_body_sha256=sha(t.body(0x5bbc210))))
    compared[CALLBACK] = launch, check_code(t, image, CALLBACK, launch, [
        (TLS,4,"FnOnce9call_once"), (REGISTRY,9,"global_registry"), (BRIDGE,4,BRIDGE_ROLE)])
    witness("bridge", bridge, check_code(t, image, BRIDGE, bridge, [
        (FOLD,4,"Folder12consume_iter"), (TLS,4,"FnOnce9call_once"), (REGISTRY,9,"global_registry"),
        (0x3b91fe0,4,"in_worker"), (0x7a160f,2,""), (0x646f068,2,""), (0x64df6b8,9,"panic_fmt"),
        (0x7d3c9f,2,""), (0x648f4f8,2,""), (0x64df6b8,9,"panic_fmt")]))
    witness("worker", fold, check_code(t, image, FOLD, fold, cleanup))
    # Unplaced object hashes from RE-002-rayon-locus-worker/{bridge,worker}.bin.
    require(sha(bridge.code) == "3b378391b7abdad0d6c587ad2bf30742b39eff106ceaf3e7a6debc16df1c2795" and
            sha(fold.code) == "7d8381fde75e78e5e089f68d682ab54cfa0dd6ac4f7a5d1b0a84e8aa3237105a", "prior bridge and worker")
    negative.update(fields_callback=rejected(fields[cb]), tls=rejected(tls),
                    rayon_slot_drop=rejected(rayon[fold.symbol(220)]))
    print("profiles",top.length,fields[cb].length,"and",parent.length,launch.length,
          "bridge",bridge.length,"worker",fold.length,"slot drop",negative["rayon_slot_drop"]["length"])
    return compared, descriptors, witnesses, negative, bytes(aux)


def packet(t, measured, controls):
    compared, descriptors, witnesses, negative, aux = measured
    meta = dict(target_sha256=SHA, inputs=inputs(), records=[], tables=[], witnesses=witnesses,
                controls=controls, profile_residuals=negative)
    code, tables = bytearray(), bytearray()
    code_index, data_index = [], []
    for va, (fn, record) in compared.items():
        position = len(code)
        record.update(source_offset=position, peers=peers(t,fn,va))
        ix = len(meta["records"])
        code.extend(fn.code)
        meta["records"].append(record)
        if va == CALLBACK:
            # Retain this comparison without duplicating node115-harness-units-b-3ddbda0.
            require(sha(fn.code) == "3240489a2aa6cd37e572e9ca167b5f5ded7d9bd1a87635365322a0fb71d09107",
                    "prior harness CallbackB")
        else:
            require(va == LOCUS, "only the Locus visitor is new")
            code_index.append(dict(id=f"node115-abci-locus-parallel-{va:x}", target="node115", component="abci",
                label=f"Locus visitor over 16 captures ({va:#x})", start=va, end=va+fn.length, evidence=RECORDS,
                source_kind="Rust 1.95.0 with Rayon 1.10.0 and typed SnapshotRoot inputs",
                boundary_basis="Complete node #115 FDE, rustc STT_FUNC, CFI, descriptor and caller edges",
                target_body_sha256=record["target_body_sha256"],
                source=dict(path=ROOT+"/bodies.bin", encoding="binary", offset=position,
                            length=fn.length, body_sha256=sha(fn.code)),
                relocations=dict(path=RECORDS, pointer=["records",ix,"relocations"])))
        c = record["comparison"]
        print(hex(va),"length",fn.length,"raw",c["raw_equal_bytes"],"fixed",c["non_relocation_bytes"],
              "operands",len(record["bindings"]),"unwind",record["unwind_differences"],record["peers"])
    for desc, (data, record) in sorted(descriptors.items()):
        ix = len(meta["tables"])
        record.update(offset=len(tables))
        meta["tables"].append(record)
        if desc in [*PARENTS.values(), 0x6479380]:
            data_index.append(dict(id=f"node115-abci-locus-parallel-table-{desc:x}", target="node115", component="abci",
                label=f"{record['tag'].title()} two-method root descriptor ({desc:#x})",
                address=desc, size=len(data), section=".data.rel.ro", evidence=RECORDS,
                source_kind="Rust 1.95.0 RootInput<Sink> vtable",
                boundary_basis="Full no-drop table with size, alignment and two verified entry points",
                target_body_sha256=sha(data),
                source=dict(path=ROOT+"/tables.bin", encoding="binary", offset=len(tables),
                            length=len(data), body_sha256=sha(data)),
                relocations=dict(path=RECORDS, pointer=["tables",ix,"relocations"])))
        tables.extend(data)
    print("tables checked",len(descriptors),"registered",len(data_index),"control lengths",controls["only_16"]["length"],
          "swapped field differences",controls["swapped_context"]["comparison"]["non_relocation_difference_offsets"])
    def encode(obj):
        return json.dumps(obj,indent=2,default=bytes.hex).encode()+b"\n"
    return {HERE/"bodies.bin":code, HERE/"tables.bin":tables, HERE/"witnesses.bin":aux,
            HERE/"records.json":encode(meta),
            HERE.parents[1]/"byte-windows"/SHARD:encode(dict(schema_version=1,windows=code_index)),
            HERE.parents[1]/"data-windows"/SHARD:encode(dict(schema_version=1,windows=[],data_windows=data_index))}


def run(write):
    t = a.Target()
    require(sha(t.data) == SHA, "node #115")
    print("node #115",SHA)
    rows, specs = decode_fields(t)
    image = uw.Image(t.data, uw.TARGET_NAMES)
    rela, = [s for s in t.sections if s["name"] == ".rela.dyn"]
    dynamic = {slot:(info & 0xffffffff,add) for slot,info,add in
               struct.iter_unpack("<QQq",t.read(rela["address"],rela["size"]))}
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        folder = Path(tmp).resolve()
        cmd = prepare(folder)
        compile_model(folder,cmd,"tests")
        for i in range(2):
            root = folder / f"build-{i}"
            root.mkdir()
            fields, rayon = [compile_model(root,cmd,profile) for profile in MODELS]
            if not i:
                controls = require_controls(t,fields,root,cmd)
            output = packet(t,measure(t,image,fields,rayon,rows,specs,dynamic),controls)
            if not i:
                previous = output
            else:
                require(output == previous, "two build drift")
        for path, data in output.items():
            if write:
                path.parent.mkdir(exist_ok=True)
                path.write_bytes(data)
            require(path.read_bytes() == data, "record drift " + str(path))
            print(path.parent.name+"/"+path.name, len(data), sha(data))
    print("PASS two builds, observed tables and fields, destination checks, unwind and mutations")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    run(parser.parse_args().write)
