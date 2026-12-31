"""Static apply_block comparison. Never load or run either input as a program."""
from collections import Counter
import hashlib
import io
import json
from pathlib import Path
import sys

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as uc

LAYOUTS = {"catchup": (0x2D23610, 8204, 0), "compact": (0x5A04E40, 6072, 0), "expanded": (0x5A06600, 6326, 0xB70)}
CATCHUP = {
    0x5C842E0: "monotonic", 0x150BFD0: "tls_depth", 0x2BDF270: "start_catchup",
    0x64E4F00: "pending", 0x231BF90: "receipts", 0x22ED710: "apply_catchup",
    0x26A1E90: "join_catchup", 0x2372650: "demote", 0x24C8560: "action_search",
    0x23B8E90: "promote", 0x24BE7C0: "ring_insert", 0x26DDC70: "tree_insert",
    0x236EAA0: "finish_catchup", 0x22ED900: "end_catchup", 0x64E0990: "utc_now",
    0x64E0AE8: "warn", 0x64E0F80: "rotate", 0x64E0020: "create_writer",
    0x2DF6940: "release_writer", 0x25F4BE0: "write_digest", 0x14C3950: "lazy",
    0x1533E80: "flush", 0x24C7660: "query_catchup", 0x26A25F0: "save_catchup",
    0x2DD0B50: "prune_raw", 0x2DD1B80: "prune_digest", 0x2D25620: "select_catchup",
}
FIXED = {
    0x5C842E0: "monotonic", 0x150BFD0: "tls_depth", 0x4E44EF0: "zip_results",
    0x4DD0010: "insert", 0x5B232A0: "release_element", 0x5B785D0: "after_actions",
    0x64E0990: "utc_now", 0x64E0AE8: "warn", 0x4E3A020: "record", 0x57F8BB0: "binary_search",
    0x4DE4A60: "split_raw", 0x4DE5AD0: "split_digest", 0x5B2A130: "timing",
}
PAIRS = {
    "begin": (0x5483850, 0x5483F50), "apply_actions": (0x5486610, 0x54864A0),
    "end_block": (0x54897E0, 0x5486720), "post": (0x5A07EC0, 0x5A08720),
    "save_bad": (0x4E4A740, 0x4E46E40),
}


def _strict_object_pairs_221_0104(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def extract(blob):
    obj = ELFFile(io.BytesIO(blob))
    require(obj["e_type"] == "ET_REL" and obj["e_machine"] == "EM_X86_64", "ELF format")
    symtab = obj.get_section_by_name(".symtab")
    result = {}
    for name in LAYOUTS:
        sym, = symtab.get_symbol_by_name(name)
        sec = obj.get_section(sym["st_shndx"])
        body = sec.data()
        require(sym["st_info"]["type"] == "STT_FUNC" and sym["st_value"] == 0
                and sym["st_size"] == len(body), "function extent")
        rel = obj.get_section_by_name(".rela" + sec.name)
        require(rel["sh_info"] == sym["st_shndx"], "relocation section")
        fields = []
        for r in rel.iter_relocations():
            ref = symtab.get_symbol(r["r_info_sym"])
            label = ref.name or obj.get_section(ref["st_shndx"]).name
            fields.append([r["r_offset"], r["r_info_type"], r["r_addend"], label])
        result[name] = body, sorted(fields)
    return result


def successors(code, pc):
    i = code[pc]
    if i.mnemonic in ("ret", "ud2", "int3"):
        return []
    out = [] if i.mnemonic == "jmp" else [pc + i.size]
    if i.mnemonic.startswith("j"):
        require(i.operands[0].type == capstone.x86.X86_OP_IMM, "indirect branch")
        out.append(i.operands[0].imm)
    require(all(p in code for p in out), "branch boundary")
    return out


def hoisted(code, resolve):
    # Follow GOT loads into SysV callee-saved registers only. Discard
    # conflicting origins at joins, including loop backedges.
    saved = {"rbx", "rbp", "r12", "r13", "r14", "r15"}
    state = {min(code): {}}
    todo = list(state)
    while todo:
        pc = todo.pop()
        i = code[pc]
        after = state[pc].copy()
        for reg in i.regs_access()[1]:
            r = i.reg_name(reg)
            full = {"ebx": "rbx", "bx": "rbx", "bl": "rbx", "bh": "rbx",
                    "ebp": "rbp", "bp": "rbp", "bpl": "rbp"}.get(r, r.rstrip("dwb") if r.startswith("r1") else r)
            after.pop(full, None)
        if i.mnemonic == "mov" and i.operands[0].type == capstone.x86.X86_OP_REG and i.operands[1].type == capstone.x86.X86_OP_MEM and i.reg_name(i.operands[1].mem.base) == "rip":
            reg = i.reg_name(i.operands[0].reg)
            if reg in saved and (role := resolve(i)):
                after[reg] = role
        for dest in successors(code, pc):
            old = state.get(dest)
            new = after if old is None else {k: v for k, v in old.items() if after.get(k) == v}
            if old != new:
                state[dest] = new
                todo.append(dest)
    return {pc: state[pc][i.op_str] for pc, i in code.items()
            if i.mnemonic == "call" and i.op_str in state.get(pc, {})}


def catchup_checks(code, calls, base):
    """Check operands independently of the selected call graph."""
    def between(a, b):
        return [i for pc, i in code.items() if calls[a] < pc - base < calls[b]]

    def one(instructions, predicate, message):
        matches = [i for i in instructions if predicate(i)]
        require(len(matches) == 1, message)
        return matches[0]

    pre = between("start_catchup", "pending")
    queue = one(pre, lambda i: (i.mnemonic, i.op_str) == ("add", "rsi, 0x40c0") or
                (i.mnemonic == "lea" and i.op_str.startswith("rsi, [") and i.op_str.endswith(" + 0x40c0]")),
                "pending queue")
    for width, offset in (("qword", 0x60), ("dword", 0x68)):
        one(pre, lambda i: i.mnemonic == "mov" and (", " + width + " ptr [") in i.op_str
            and i.op_str.endswith(f" + {offset:#x}]"), "stored clock")
    stride = one(between("pending", "receipts"),
                 lambda i: i.mnemonic == "imul" and i.op_str.endswith(", 0x148"), "pending stride")
    thresholds = []
    for start, end, n in (("join_catchup", "demote", 32), ("action_search", "promote", 64)):
        cmp = one(between(start, end), lambda i: i.mnemonic == "cmp" and i.op_str.endswith(f", {n:#x}"),
                  "map threshold")
        thresholds.append(cmp.address - base)
    gate = one(between("write_digest", "lazy"),
               lambda i: i.mnemonic == "cmp" and " + 0x32a]," in i.op_str, "flush gate")
    return dict(queue=queue.address-base, stride=stride.address-base, thresholds=thresholds, gate=gate.address-base)


def project(body, name, pad, fields=None, local=None):
    va, _, shift = LAYOUTS[name]
    base = va if fields is None else 0
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    code = {i.address: i for i in decoder.disasm(body, base)}
    require(sum(i.size for i in code.values()) == len(body), "instruction extent")
    suffix = "_wide" if shift else ""
    destinations = dict(FIXED)
    destinations.update({pair[int(bool(shift))]: role for role, pair in PAIRS.items()})
    symbols = {s: s for s in FIXED.values()}
    symbols.update({s + suffix: s for s in PAIRS})
    begin, post = "begin", "post"
    if name == "catchup":
        destinations = CATCHUP
        symbols = {s: s for s in destinations.values()}
        begin, post = "start_catchup", "select_catchup"
    if local:
        require(name in ("compact", "expanded"), "typed layout")
        destinations.update({0x59CE450: "payload_drop", 0x59D35B0: "merged_drop"})
        symbols = {k: v for k, v in symbols.items() if v not in local.values()}
    refs = {off: (kind, add, sym) for off, kind, add, sym in fields or []}
    def load(i):
        if fields is None:
            return destinations.get(i.address + i.size + i.operands[1].mem.disp)
        kind, add, symbol = refs.get(i.address + i.size - 4, (None, None, None))
        if symbol in symbols:
            require((kind, add) == (9, -4) and i.bytes[-4:] == bytes(4), "load field")
            return symbols[symbol]
        return None

    indirect = hoisted(code, load)
    calls = {}
    roles = {}
    totals = Counter()
    for pc, i in code.items():
        if pc - base >= pad or i.mnemonic != "call":
            continue
        role = indirect.get(pc)
        if fields is None:
            if i.bytes[0] == 0xe8 or i.bytes[:2] == b"\xff\x15":
                dest = pc + i.size + int.from_bytes(i.bytes[-4:], "little", signed=True)
                role = destinations.get(dest)
        elif pc + i.size - 4 in refs:
            kind, add, sym = refs[pc + i.size - 4]
            if local and sym in local:
                require((kind, add) == (4, -4) and i.bytes == b"\xe8" + bytes(4), "helper call")
                role = local[sym]
            else:
                role = symbols.get(sym)
            if role and not (local and sym in local):
                require((kind, add) == (9, -4) and i.bytes == b"\xff\x15" + bytes(4), "call field")
        if role:
            totals[role] += 1
            label = role + (str(totals[role]) if role in ("tls_depth", "timing", "utc_now") else "")
            roles[pc] = label
            calls[label] = pc - base
    expected = Counter(destinations.values())
    expected.update(tls_depth=3, utc_now=1)
    expected["timing"] = 4 if shift else 0
    require(totals == expected, f"call roles {totals - expected} {expected - totals}")

    def following(entry):
        todo, seen, found = [entry], set(), set()
        while todo:
            pc = todo.pop()
            if pc in seen:
                continue
            seen.add(pc)
            require(pc in code, "branch boundary")
            i = code[pc]
            if pc in roles:
                found.add(roles[pc])
            elif i.mnemonic == "ret":
                found.add("return")
            else:
                todo.extend(successors(code, pc))
        return sorted(found)

    edges = {"entry": following(base)}
    for pc, label in roles.items():
        edges[label] = following(pc + code[pc].size)
    ins = list(code.values())
    timing = []
    for j, inst in enumerate(ins):
        if roles.get(inst.address) == "timing" + str(len(timing) + 1):
            prefix = [(i.mnemonic, i.op_str) for i in ins[j-3:j]]
            require(("mov", f"esi, {len(timing)+1}") in prefix
                    and ("add", "rdi, 0x12a0") in prefix, "timing arguments")
            timing.append(inst.address - base)
    require(len(timing) == expected["timing"], "timing count")
    replay, = [i for i in ins if i.mnemonic == "lock inc"]
    require(replay.op_str.endswith(" + 0x10]"), "counter displacement")
    tag, = [i for i in ins if i.mnemonic == "cmp" and
            i.op_str.endswith(f" + {0xb9a + shift:#x}], 3")]
    require(tag.address < base + calls[begin], "feature guard")
    for displacement in (0x10e8 + shift, 0x10f0 + shift):
        hits = [i.address - base for i in ins if i.op_str.endswith(f" + {displacement:#x}]")]
        require(any(pc < calls[begin] for pc in hits) and any(pc > calls[post] for pc in hits),
                "freeze comparison")
    stores = []
    ret, = [i.address for i in ins if i.mnemonic == "ret"]
    for i in ins:
        if not base + calls[post] < i.address < ret or not i.mnemonic.startswith("mov"):
            continue
        dst = i.operands[0]
        if dst.type == capstone.x86.X86_OP_MEM and i.reg_name(dst.mem.base) == "rax":
            require(not dst.mem.index, "indexed return store")
            stores.append([i.address - base, dst.mem.disp, dst.size])
    covered = sorted(n for _, at, size in stores for n in range(at, at + size))
    require(covered == list(range(249)) and stores[-1][1:] == [248, 1], "result stores")
    extra = {"catchup": catchup_checks(code, calls, base)} if name == "catchup" else {}
    return dict(**extra, size=len(body), sha256=digest(body), instructions=len(code), calls=calls, edges=edges,
                first_pad=pad, timing=timing, replay=replay.address-base, tag=tag.address-base, stores=stores)


def first_pad(frame, length):
    require(frame["range"] == length, "frame extent")
    return min(row[2] for row in frame["sites"] if row[2])


def compile_case():
    import shutil
    import subprocess
    import tempfile

    alloc = HERE.parent / "RE-009-node115-abci-maintenance-thread/probe/alloc.rs"
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        shutil.copyfile(alloc, Path(tmp) / "alloc.rs")
        shutil.copyfile(HERE / "apply.rs", Path(tmp) / "apply.rs")
        subprocess.run(["rustc", "+1.95.0", "--edition=2024", "-Copt-level=3", "-Coverflow-checks=yes",
                        "-Ccodegen-units=1", "-Crelocation-model=pie", "-Awarnings", "--crate-type=lib",
                        "--emit=obj", "apply.rs", "-o", "body.o"], cwd=tmp, check=True)
        blob = (Path(tmp) / "body.o").read_bytes()
        obj = uc.Object(blob)
        data = extract(blob)
        result = {}
        for aliases, section, offset, length in obj.functions():
            for name in aliases:
                if name in data:
                    body, fields = data[name]
                    require(obj.body(section, offset, length)[0] == body, "section binding")
                    result[name] = (body, fields, first_pad(obj.frame(section, offset), length))
        require(set(result) == set(LAYOUTS), "compiler functions")
        return result


def equal_edges(native, model):
    require(native["edges"] == model["edges"], "projected call adjacency")


def report(target, compiled):
    result = {}
    for name, (va, length, _) in LAYOUTS.items():
        require(target.fdes[va]["end"] == va + length, "target extent")
        native = project(target.body(va, length), name, first_pad(target.frame(va), length))
        body, fields, pad = compiled[name]
        require(len(body) != length, "recheck aligned body")
        model = project(body, name, pad, fields)
        equal_edges(native, model)
        result[name] = dict(start=va, end=va+length, target=native, compiler=model,
                            comparison_mode="extent-mismatch", fields=fields)
    return dict(target_sha256=uc.SHA256, layouts=result)


def load():
    records = json.loads((HERE / "records.json").read_bytes(), object_pairs_hook=_strict_object_pairs_221_0104)["layouts"]
    return {k: ((HERE / (k + ".bin")).read_bytes(), v["fields"], v["compiler"]["first_pad"])
            for k, v in records.items()}


def main():
    import argparse

    parser = argparse.ArgumentParser()
    parser.add_argument("--rebuild", action="store_true")
    parser.add_argument("--stdout", action="store_true")
    args = parser.parse_args()
    compiled = compile_case() if args.rebuild else load()
    if args.rebuild:
        require(compiled == compile_case(), "non-reproducible Rust output")
    target = uc.load_target()
    doc = report(target, compiled)
    files = {k + ".bin": v[0] for k, v in compiled.items()}
    files["records.json"] = (json.dumps(doc, sort_keys=True, indent=2) + "\n").encode()
    if args.rebuild:
        import worker_probe
        worker = worker_probe.rebuild(sys.modules[__name__], target)
        files["worker.json"] = (json.dumps(worker, sort_keys=True, indent=2) + "\n").encode()
        import typed
        extra, sections = typed.rebuild(sys.modules[__name__], target)
        files.update(sections)
        files["typed.json"] = (json.dumps(extra, sort_keys=True, indent=2) + "\n").encode()
    if args.stdout:
        require(args.rebuild, "rebuild required")
        print(json.dumps({k: v.hex() for k, v in files.items()}))
        return
    for k, data in files.items():
        require((HERE / k).read_bytes() == data, "changed " + k)
    for name, record in doc["layouts"].items():
        model, native = record["compiler"], record["target"]
        edges = sum(map(len, model["edges"].values()))
        print(name, model["size"], "vs", native["size"], "bytes,", len(model["calls"]),
              "selected calls,", edges, "projected edges, extent mismatch")


if __name__ == "__main__":
    main()
