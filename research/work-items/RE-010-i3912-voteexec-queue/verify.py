"""VoteGlobal EE, the shared queue clone closure, and the optional Bytes field."""
import argparse
import importlib.util
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "vote_dispatch", HERE.parent / "RE-010-i3912-voteexec-dispatch/verify.py")
dispatch = importlib.util.module_from_spec(spec)
spec.loader.exec_module(dispatch)
from byte_progress import compare, digest, require
import unwind_compare_115 as unwind

REL = HERE.relative_to(dispatch.ROOT).as_posix()
START = 0x561b850
PANIC = 0x1681da0
RUST = "59807616e1fa2540724bfbac14d7976d7e4a3860"
PATH = f"/rustc/{RUST}/library/core/src/iter/adapters/enumerate.rs"
OBJECTS = ("helper.bin", "caller.bin", "queue.bin", "vector.bin")
PUSHES = (0x2934140, 0x5428f70, 0x5428f70)


def functions(obj, token):
    return [(names[0], index, n) for names, index, offset, n in obj.functions()
            if token in names[0] and offset == 0 and n == len(obj.section(index))]


def extract(archive):
    """Select unmodified rustc objects by symbol, never by target bytes."""
    out = {}
    for member in subprocess.check_output(["ar", "t", archive], text=True).splitlines():
        if not member.endswith(".rcgu.o"):
            continue
        data = subprocess.check_output(["ar", "p", archive, member])
        obj = unwind.Object(data)
        for kind, needle in zip(OBJECTS, ["8call_mut", "vec_deque..VecDeque", "8apply_ee", "alloc..vec..Vec"]):
            for name, _, size in functions(obj, needle):
                if kind == "helper.bin" and size != 481:
                    continue
                if kind in ("caller.bin", "vector.bin") and "5clone17" not in name:
                    continue
                require(kind not in out, "ambiguous source member")
                out[kind] = data
    require(set(out) == set(OBJECTS), "missing codegen unit")
    return out


def fields(obj, section):
    return [dict(offset=at, width=4, kind=kind, symbol=obj.symbol(index), addend=add)
            for at, (kind, index, add) in sorted(obj.relocations(section).items())]


def source(data):
    obj = unwind.Object(data)
    (name, section, size), = functions(obj, "8call_mut")
    require("core3ops8function5impls" in name and "FnMut" in name, "source function")
    require(size == 481, "source extent")
    rel = fields(obj, section)
    require([(r["offset"], r["kind"], r["addend"]) for r in rel] == [(471, 2, -4), (477, 9, -4)],
            "source relocation fields")
    require(rel[1]["symbol"].endswith("11panic_const24panic_const_add_overflow"), "overflow symbol")
    location = obj.syms[obj.relocations(section)[471][1]][2]
    require(obj.section(location) == struct.pack("<QQII", 0, len(PATH), 141, 17), "source Location")
    (at, (kind, sym, add)), = obj.relocations(location).items()
    require((at, kind, add) == (0, 1, 0) and
            obj.section(obj.syms[sym][2]).startswith(PATH.encode()), "source Location pointer")
    return obj, name, section, rel


def reference_targets(image, captured, rel):
    addresses = []
    for row in rel:
        at = row["offset"]
        delta, = struct.unpack_from("<i", captured, at)
        addresses.append(START + at + 4 + delta)
    require(addresses == [0x64a9878, 0x64df520], "relocation destination")
    loc, slot = addresses
    require(image.label(loc) == PATH and image.read(loc+16, 8) == struct.pack("<II", 141, 17),
            "target Location")
    require(image.rela[slot] == PANIC and PANIC in image.frames, "target panic slot")
    body = image.body(PANIC)
    message = PANIC + 14 + struct.unpack_from("<i", body, 10)[0]
    require(body[7:10] == b"\x48\x8d\x3d" and
            image.read(message, 28) == b"attempt to add with overflow", "target panic text")
    return dict(location=loc, file=PATH, line=141, column=17, slot=slot, panic=PANIC, message=message)


def match_body(image, body, captured, rel):
    result = compare(body, captured, rel)
    require(result["relocation_qualified"], "difference outside compiler relocations")
    return result, reference_targets(image, captured, rel)


def target_callers(image):
    expected = {
        START: [0x5846186, 0x58461c6, 0x5846236, 0x5846266],
        0x5845e40: [0x55ed667], 0x5b40120: [0x55ed4e2],
        0x55ea030: [0x5a6c058], 0x4fdbd10: [0x58460f8],
    }
    found = {k: [] for k in expected}
    text = image.secs[".text"]
    start = text["offset"]
    for m in re.compile(rb"[\xe8\xe9]").finditer(image.data, start, start + text["size"] - 4):
        pc = m.start() + text["address"] - start
        dest = pc + 5 + struct.unpack_from("<i", image.data, m.start()+1)[0]
        if dest in found:
            found[dest].append(pc)
    require(expected == found and not found.keys() & set(image.rela.values()), "incoming edges")
    records = []
    for dest, sites in found.items():
        parent = (0x5845e40 if dest in (START, 0x4fdbd10) else
                  0x5a6bfb0 if dest == 0x55ea030 else 0x55ea030)
        for pc in sites:
            require(parent < pc < image.frames[parent]["end"] and
                    image.read(pc, 1) == b"\xe8", "caller FDE")
            records.append(dict(caller=parent, site=pc, target=dest))
    return records


def object_edges(objects, helper):
    caller = unwind.Object(objects["caller.bin"])
    vector = unwind.Object(objects["vector.bin"])
    queue = unwind.Object(objects["queue.bin"])
    (deque_symbol, i, deque_size), = functions(caller, "5clone17")
    (vector_symbol, j, vector_size), = functions(vector, "5clone17")
    (_, k, _), = functions(queue, "8snapshot")
    require("vec_deque..VecDeque" in deque_symbol and "alloc..vec..Vec" in vector_symbol,
            "clone symbols")
    snapshot = fields(queue, k)
    require([r["symbol"] for r in snapshot[:2]] == [vector_symbol, deque_symbol], "snapshot edges")
    bindings = [r for r in fields(caller, i) if r["symbol"] == helper]
    require(len(bindings) == 4 and all(r["kind"] == 4 and r["addend"] == -4 and
                                      caller.section(i)[r["offset"]-1] == 0xe8 for r in bindings),
            "four source clone callbacks")
    (_, apply_section, apply_size), = functions(queue, "8apply_ee")
    (append_name, append_section, _), = functions(queue, "6append")
    require([r["symbol"] for r in fields(queue, apply_section)] == ["memcpy", "memcpy", append_name],
            "queue clone payload edges")
    return dict(snapshot=[r["symbol"] for r in snapshot[:2]],
                source_closure_calls=[r["offset"]-1 for r in bindings],
                deque_bytes=deque_size, vector_bytes=vector_size, apply_bytes=apply_size,
                apply_hex=queue.section(apply_section).hex(),
                apply_relocations=fields(queue, apply_section),
                append_relocations=fields(queue, append_section))


def measure(image, objects):
    obj, name, section, rel = source(objects["helper.bin"])
    body = obj.section(section)
    captured = image.body(START)
    comparison, refs = match_body(image, body, captured, rel)
    src = obj.frame(section, 0)
    tgt = unwind.Image(image.data).frame(START)
    require(unwind.differences(src, tgt) == [], "CFI or LSDA drift")
    record = dict(start=START, end=START+len(captured), fde=tgt["fde"], cie=tgt["cie_va"],
                  function=name, source_offset=obj.sh[section][4], source_length=len(body),
                  source_body_sha256=digest(body), target_body_sha256=digest(captured),
                  target_hex=captured.hex(), references=refs, relocations=rel, comparison=comparison,
                  unwind={k: v.hex() if isinstance(v, bytes) else v for k, v in src.items() if k in unwind.FIELDS})
    caller = unwind.Object(objects["caller.bin"])
    vector = unwind.Object(objects["vector.bin"])
    queue = unwind.Object(objects["queue.bin"])
    controls = []
    for obj, label, target in [(caller, "5clone17", 0x5845e40), (vector, "5clone17", 0x5b40120),
                               (queue, "6append", PUSHES[0]), (queue, "6append", PUSHES[1])]:
        (symbol, index, size), = functions(obj, label)
        raw, rebuilt = image.body(target), obj.section(index)
        controls.append(dict(name=symbol, target=target, target_bytes=len(raw), source_bytes=size,
                             source_sha256=digest(rebuilt), target_sha256=digest(raw),
                             comparison=compare(rebuilt, raw, fields(obj, index))
                             if size == len(raw) else "different lengths"))
    return dict(records=[record], target_sha256=dispatch.SHA,
                object_sha256={k: digest(v) for k, v in objects.items()},
                source_sha256=digest((HERE / "queue.rs").read_bytes()),
                object_edges=object_edges(objects, name), target_edges=target_callers(image),
                controls=controls)


def candidate(record):
    r, = record["records"]
    entry = dict(id="node115-i3912-voteexec-queue-561b850", target="node115",
                 label="core FnMut call_mut in the VecDeque clone of 192-byte VoteGlobal EE queue records",
                 component="action-wire", dependency="rust-core", start=r["start"], end=r["end"],
                 target_body_sha256=r["target_body_sha256"],
                 source=dict(path=f"{REL}/helper.bin", encoding="binary", offset=r["source_offset"],
                             length=r["source_length"], body_sha256=r["source_body_sha256"]),
                 source_kind="rustc 1.95.0 sysroot monomorphization with independently reconstructed EE record",
                 boundary_basis="Complete #115 FDE and matching STT_FUNC, CFI, two ELF relocation referents",
                 evidence=f"{REL}/records.json",
                 relocations=dict(path=f"{REL}/records.json", pointer=["records", 0, "relocations"]))
    return dict(schema_version=1, windows=[entry])


def field_types(image):
    """Independent field order from ABCI's root/option/inner descriptor visitors."""
    def layout(table):
        size, align = struct.unpack("<QQ", image.read(table+8, 16))
        return dict(table=table, size=size, align=align, drop=image.rela.get(table),
                    visitor=image.rela[table+24], descriptor=image.rela[table+32])

    root = [layout(site-24) for site, dest in image.rela.items() if dest == 0x37bed40]
    require([r["drop"] for r in root] == [0x23106a0, 0x24b52b0, 0x57e4080, 0x5b24640] and
            all((r["size"], r["align"], r["descriptor"]) == (192, 8, 0x37bece0) for r in root),
            "192-byte root vtables")
    outer, refs = dispatch.disassemble(image, 0x37bed40)
    require(list(refs.values())[:4] == [0x646a948, 0x646a970, 0x646a998, 0x646a9c0],
            "root field table pointers")
    require([op for op in outer.values() if re.match(r"lea \w+,\[rdi\+", op)] ==
            ["lea rcx,[rdi+0x20]", "lea rcx,[rdi+0x80]", "lea rdx,[rdi+0x94]",
             "lea rdx,[rdi+0xa8]"] and "add rdi,0x28" in outer.values()
            and "mov QWORD PTR [rsp+0x38],rdi" in outer.values(), "root offsets")
    fields = [layout(x) for x in (0x646a948, 0x646a970, 0x646a970, 0x646a998, 0x646a970, 0x646a9c0)]
    require([(x["size"], x["align"]) for x in fields] ==
            [(8, 8), (20, 1), (20, 1), (32, 8), (20, 1), (88, 8)], "root fields")
    require(fields[-1]["visitor"] == 0x4514b70 and fields[-1]["drop"] == 0x38ff030, "option")
    option, opt_refs = dispatch.disassemble(image, fields[-1]["visitor"])
    require(0x648edf0 in opt_refs.values() and "cmp QWORD PTR [rdi],0x0" in option.values(),
            "optional niche")
    inner = layout(0x648edf0)
    require((inner["size"], inner["align"], inner["visitor"]) == (88, 8, 0x44fe2f0), "inner object")
    visitor, inner_refs = dispatch.disassemble(image, inner["visitor"])
    require(list(inner_refs.values()) == [0x648dd80, 0x648a248, 0x648cb38, 0x6488520, 0x648dda8],
            "inner field pointers")
    require([op for op in visitor.values() if op.startswith("lea rcx,[rdi+")] ==
            ["lea rcx,[rdi+0x20]", "lea rcx,[rdi+0x50]", "lea rcx,[rdi+0x40]", "lea rcx,[rdi+0x48]"]
            and "mov QWORD PTR [rsp+0x48],rdi" in visitor.values(), "inner field offsets")
    contents = [layout(x) for x in inner_refs.values()]
    require([(x["size"], x["align"]) for x in contents] ==
            [(32, 1), (4, 4), (8, 8), (8, 8), (32, 8)], "inner field sizes")
    require(contents[-1]["drop"] == 0x44e1ab0 and
            image.body(0x44e1ab0) == image.body(inner["drop"]), "bytes drop")
    return dict(root=root, fields=fields, root_offsets=[32, 128, 148, 0, 168, 40],
                inner=inner, contents=contents, inner_offsets=[32, 80, 64, 72, 0])


def tables(image):
    # Only examples with concrete clone/drop slots, not a claim about the
    # runtime provenance of any particular pending item.
    families = {
        "shared": (0x6404008, 0x161bcf0, 0x161bc50),
        "promotable_odd": (0x64040c0, 0x161c5d0, 0x161c3f0),
        "promotable_even": (0x64040e8, 0x161c620, 0x161c4c0),
        "bytes_mut_shared": (0x6404170, 0x161cf40, 0x161cf00),
    }
    static = [p-8 for p, value in image.rela.items() if value == 0x161be20
              and image.rela.get(p+8) == 0x161bd80]
    require(len(static) == 56, "static Bytes table instances")
    for i, p in enumerate(static):
        clone, release = image.rela[p], image.rela[p+32]
        require(image.body(release) == b"\xc3" and len(image.body(clone)) == 30, "static clone/drop")
        families[f"static_{i}"] = (p, clone, release)
    examples = {}
    for key, (base, clone, release) in families.items():
        members = [image.rela[base + j*8] for j in range(5)]
        require(members[0] == clone and members[4] == release and
                all(addr in image.frames for addr in members), "Bytes vtable slots")
        examples[key] = dict(table=base, members=members)
    return examples


def source_ops(objects, queue_path):
    ob = unwind.Object(objects["queue.bin"])
    (_, sh, _), = functions(ob, "8apply_ee")
    listing = subprocess.check_output([
        shutil.which("gobjdump") or "objdump", "-dw", "-Mintel", "-j", ob.section_name(sh), queue_path
    ], text=True)
    ops, cursor = {}, 0
    for addr, data, op in re.findall(r"^ *([0-9a-f]+):\t([^\t\n]+)\t([^\n]+)", listing, re.M):
        pc, blob = int(addr, 16), bytes.fromhex(data)
        require(pc == cursor and ob.section(sh)[pc:pc+len(blob)] == blob, "apply_ee instructions")
        cursor += len(blob)
        ops[pc] = " ".join(op.split("#")[0].split("<")[0].split())
    require(cursor == len(ob.section(sh)), "incomplete apply_ee")
    return ops


def arm_shape(ops, register, state, stack, source):
    """Check both boolean branches, including the null and non-null paths."""
    pcs = sorted(ops)
    asm = [ops[p] for p in pcs]

    def index(op):
        indexes = [i for i, v in enumerate(asm) if v == op]
        require(len(indexes) == 1, "expected one " + op)
        return indexes[0]

    def branch(i, mnemonic):
        require(asm[i].startswith(mnemonic+" "), "conditional edge")
        return pcs.index(int(asm[i].split()[1], 16))

    def slot(at):
        return f"QWORD PTR [{register}+{state+at:#x}]"

    require(asm[:2] == ["mov rax," + slot(48), "test rax,rax"], "empty deque")
    empty = branch(2, "je")
    if source:
        require(asm[empty] == "ret", "source empty return")
    else:
        require(asm[empty+1].endswith(",0x1a2"), "target success")
    start = index("mov rcx," + slot(24))
    scratch = "r8" if source else "rdi"
    require(asm[start+1:start+9] == [
        "mov rdx," + slot(40), "lea rsi,[rdx+0x1]", "xor r8d,r8d" if source else "xor edi,edi",
        "cmp rsi,rcx", f"cmovae {scratch},rcx", "neg " + scratch,
        f"lea rcx,[rdx+{scratch}*1]", "inc rcx"], "head wraps at capacity")
    head = index("mov " + slot(40) + ",rcx")
    require(asm[head+1:head+5] == ["dec rax", "mov " + slot(48) + ",rax",
                                  "lea rsi,[rdx+rdx*2]", "shl rsi,0x6"], "192-byte stride")
    require(head + 4 < index("add rsi," + slot(32)), "deque data pointer")
    calls = [i for i, op in enumerate(asm) if op.startswith("call ")]
    require(len(calls) == 5 and asm[calls[0]-1] == "mov edx,0xc0" and
            asm[calls[3]-2] == "mov edx,0xc0", "record copies")
    check = calls[0]+1
    flag = "bpl" if source else "bl"
    require(asm[check] == f"test {flag},{flag}", "discard flag")
    retain = branch(check+1, "je")
    require(retain == calls[2]-6 and check+2 == calls[1]-6, "boolean routing")
    skip = calls[2]+1
    require(asm[skip] == f"mov QWORD PTR [rsp+{stack+40:#x}],0x0", "clear optional before push")
    end = branch(calls[1]+1, "jmp")
    require(end == (calls[4]+1 if source else empty), "discard bypasses append")
    for j in (1, 2):
        pos = calls[j]
        require(asm[pos-6:pos-4] == [f"mov rax,QWORD PTR [rsp+{stack+40:#x}]", "test rax,rax"],
                "optional pointer")
        require(branch(pos-4, "je") == (end if j == 1 else skip), "null payload edge")
        require(asm[pos-3:pos+1] == [f"lea rdi,[rsp+{stack+64:#x}]",
                                     f"mov rsi,QWORD PTR [rsp+{stack+48:#x}]",
                                     f"mov rdx,QWORD PTR [rsp+{stack+56:#x}]",
                                     "call QWORD PTR [rax+0x20]"], "Bytes drop ABI")
    if not source:
        require(asm[skip+1] == f"add {register},{state:#x}" and
                asm[head-1] == "movzx ebx,BYTE PTR [r15+0x8]", "EE state and flag")
    return dict(queue=state, pending=state+24, head_store=pcs[head], length_store=pcs[head+2],
                clear=pcs[skip], indirect=[pcs[calls[1]], pcs[calls[2]]],
                copy=[pcs[calls[0]], pcs[calls[3]]], append=pcs[calls[4]], empty=pcs[empty])


def attribution(image, objects, queue_path):
    names = dispatch.writers(image)[0]
    require(names[""][78] == "EE", "EE ordinal")
    external = dispatch.imports(image)
    arms = []
    for i, reg in enumerate(["r12", "r13", "r13"]):
        g = dispatch.Graph(image, i, names, external)
        ops = {p: g.ops[p] for p in g.leaves["EE"]}
        arm = arm_shape(ops, reg, 0x42b8 if i == 2 else 0x3748, 0x130, False)
        require(all(g.call[p] == "memcpy" for p in arm["copy"]) and
                g.call[arm["append"]] == PUSHES[i], "append or copy")
        arms.append(dict(**arm, entry=g.roots["EE"], executor=g.entry, push_target=PUSHES[i]))
    state = dispatch.disassemble(image, 0x55ea030)[0]
    require([state[p] for p in (0x55ed4ce, 0x55ed4d3, 0x55ed4e2, 0x55ed62b, 0x55ed630, 0x55ed667)] ==
            ["mov r14,QWORD PTR [rsp+0x8]", "lea rsi,[r14+0x3748]", "call 5b40120",
             "mov rbx,QWORD PTR [rsp+0x8]", "lea rsi,[rbx+0x3760]", "call 5845e40"], "snapshot")
    caller = dispatch.disassemble(image, 0x5845e40)[0]
    require([p for p, op in caller.items() if op == "call 561b850"] ==
            [0x5846186, 0x58461c6, 0x5846236, 0x5846266], "enumeration sites")
    clone = dispatch.disassemble(image, START)[0]
    require({"mov r8,QWORD PTR [rsi+0x28]", "test r8,r8", "lea rax,[rsi+0x40]",
             "mov rdx,QWORD PTR [rsi+0x30]", "mov rcx,QWORD PTR [rsi+0x38]",
             "call QWORD PTR [r8]", "inc QWORD PTR [rcx]", "shl rsi,0x6"} <= set(clone.values()),
            "clone ABI")
    return dict(arms=arms, source_arm=arm_shape(source_ops(objects, queue_path), "rdi", 0, 0, True),
                descriptor=field_types(image), tables=tables(image))


def negative(archive):
    """The earlier single 20-byte inner field gives the right overall size but different code."""
    attempts = []
    for member in subprocess.check_output(["ar", "t", archive], text=True).splitlines():
        if member.endswith(".rcgu.o"):
            obj = unwind.Object(subprocess.check_output(["ar", "p", archive, member]))
            for symbol, index, n in functions(obj, "8call_mut"):
                attempts.append(dict(function=symbol, size=n, bytes=obj.section(index).hex()))
    require(len(attempts) == 2 and all(attempt["size"] != 481 for attempt in attempts),
            "negative extent")
    return sorted(attempts, key=lambda d: d["size"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, help="clean local release rlib")
    parser.add_argument("--negative", type=Path, help="earlier 20-byte-field model")
    parser.add_argument("--write", action="store_true", help="regenerate stored evidence")
    parser.add_argument("--candidate", type=Path)
    args = parser.parse_args()
    if args.write:
        require(args.archive is not None and args.negative is not None, "supply both release archives")
        for name, blob in extract(args.archive).items():
            (HERE / name).write_bytes(blob)
        (HERE / "negative.json").write_text(json.dumps(negative(args.negative), indent=2, sort_keys=True) + "\n")
    stored = {name: (HERE / name).read_bytes() for name in OBJECTS}
    if args.archive is not None:
        require(extract(args.archive) == stored, "release object drift")
        print("rebuild matched", *(f"{k} {digest(v)}" for k, v in sorted(stored.items())))
    if args.negative is not None:
        attempts = negative(args.negative)
        require(attempts == json.loads((HERE / "negative.json").read_text()), "negative drift")
        print("negative layout extents", [r["size"] for r in attempts])
    image = dispatch.Target(dispatch.NODE.read_bytes())
    proof = measure(image, stored)
    proof["attribution"] = attribution(image, stored, HERE / "queue.bin")
    output = HERE / "records.json"
    if args.write:
        output.write_text(json.dumps(proof, sort_keys=True, indent=2) + "\n")
    require(proof == json.loads(output.read_text()), "saved comparison drift")
    if args.candidate is not None:
        args.candidate.write_text(json.dumps(candidate(proof), separators=(",", ":"), sort_keys=True) + "\n")
    print("target", dispatch.SHA)
    print("0x561b850", proof["records"][0]["comparison"])
    print("unwind fields equal", unwind.FIELDS)
    for row in proof["controls"]:
        comparison = row["comparison"]
        same = comparison if isinstance(comparison, str) else comparison["relocation_qualified"]
        print("control", hex(row["target"]), row["source_bytes"], row["target_bytes"], same)
    print("checked EE branches", len(proof["attribution"]["arms"]), "Bytes tables",
          len(proof["attribution"]["tables"]))


if __name__ == "__main__":
    main()
