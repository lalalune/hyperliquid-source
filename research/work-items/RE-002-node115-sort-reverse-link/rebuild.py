"""Place remaining drift, median pivot and reserve calls in node #115."""
import argparse
from collections import defaultdict
import json
from pathlib import Path
import re
import runpy
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
CORE = HERE.parent / "RE-002-node115-core-sort-link"
S = runpy.run_path(str(CORE / "rebuild.py"))
V = runpy.run_path(str(HERE.parent / "RE-002-node115-vecdeque-growth-link" / "rebuild.py"))
C, A = V["C"], V["A"]
digest, require = A["digest"], A["require"]
PIVOT = "_ZN4core5slice4sort6shared5pivot11median3_rec17h"
DRIFT, QUICK, SMALL = S["DRIFT"], S["QUICK"], S["SMALL"]
FMT = "_RNvNtCsgEmfK2I1SDS_4core9panicking9panic_fmt"
INDEX = "_RNvNtNtCsgEmfK2I1SDS_4core5slice5index16slice_index_fail"
PATH = "/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/core/src/slice/sort/stable/quicksort.rs"
RESERVE = A["RESERVE"]


def local_sections(obj, wanted):
    """Resolve anonymous STT_SECTION references in the small-sort compiler object."""
    offset, = struct.unpack_from("<Q", obj, 40)
    width, count, names = struct.unpack_from("<HHH", obj, 58)
    header = struct.Struct("<IIQQQQIIQQ")
    zero = header.unpack_from(obj, offset)
    sections = [header.unpack_from(obj, offset + i * width) for i in range(count or zero[5])]
    extended = next((s for s in sections if s[1] == 18), None)
    names = zero[6] if names == 0xffff else names

    def section_name(index):
        at = sections[names][4] + sections[index][0]
        return S["symbol_name"](obj[at:obj.index(0, at)].decode())

    result = {}
    for sec in sections:
        if sec[1] != 4 or section_name(sec[7]) not in wanted:
            continue
        owner = section_name(sec[7])
        for at in range(sec[4], sec[4] + sec[5], 24):
            pos, info, _ = struct.unpack_from("<QQq", obj, at)
            i = info >> 32
            _, kind, _, idx = struct.unpack_from("<IBBH", obj, sections[sec[6]][4] + 24 * i)
            if kind & 15 != 3:
                continue
            if idx == 0xffff:
                idx, = struct.unpack_from("<I", obj, extended[4] + 4 * i)
            result[owner, pos] = section_name(idx)
    return result


def compile_templates(deps, rows):
    templates = {}
    measured = {row["source_symbol"] for row in rows}
    for path in sorted(deps.glob("*hl_w12_coll*.rcgu.o.rcgu.o")):
        obj = path.read_bytes()
        if not obj.startswith(b"\x7fELF"):
            continue
        chosen = {}
        for aliases, source, fields in C["object_functions_xindex"](obj):
            for symbol in aliases:
                name = re.sub(r"\.llvm\.\d+$", "", symbol)
                if name.startswith((DRIFT, QUICK, SMALL, PIVOT, RESERVE, V["FINISH"])):
                    chosen[name] = source, fields
        if not chosen:
            continue
        named = A["names_by_function"](obj, chosen)
        unnamed = {n for n in named if n in measured and any(not f[3] for f in named[n])}
        local = local_sections(obj, unnamed) if unnamed else {}
        for symbol, fields in named.items():
            if symbol in unnamed:
                fields = [(p, k, a, n or local[symbol, p]) for p, k, a, n in fields]
            raw, original = chosen[symbol]
            require([f[:3] for f in fields] == sorted(original), "inconsistent compiler relocation geometry")
            require(symbol not in templates, "duplicate saved section")
            templates[symbol] = raw, fields
    for row in rows:
        raw, fields = templates[row["source_symbol"]]
        S["check_template"](row, raw, fields)
        require(digest(raw) == row["source_body_sha256"], "recompiled section hash")
    return templates


def panic_bindings(slots, read):
    census = json.loads((V["STD"] / "census.json").read_bytes())["records"]
    objects = (V["STD"] / "bodies.bin").read_bytes()
    result = {}
    for name in (FMT, INDEX, S["PANIC"]):
        row, = [r for r in census if r["symbol"] == name]
        first = row["source_offset"]
        source = objects[first:first + row["end"] - row["start"]]
        require(digest(source) == row["source_body_sha256"] and
                C["compare"](source, read(row), row["relocations"])["relocation_qualified"],
                "unverified sysroot helper")
        result[name], = slots[row["start"]]
    return result


def decode(path, va, raw):
    """Use instruction boundaries from a complete GNU x86-64 disassembly of a held-out FDE."""
    path.write_bytes(raw)
    lines = subprocess.check_output(["objdump", "-D", "-z", "-b", "binary", "-m", "i386:x86-64",
                                     "--insn-width=16", f"--adjust-vma={va:#x}", path], text=True)
    next_address = va
    for line in lines.splitlines():
        parts = line.split("\t")
        if len(parts) < 3 or not parts[0].strip().endswith(":"):
            continue
        address = int(parts[0].strip()[:-1], 16)
        code = bytes.fromhex(parts[1])
        require(address == next_address and raw[address - va:address - va + len(code)] == code,
                "instruction boundary mismatch")
        require("(bad)" not in line and ".byte" not in line, "invalid witness instruction")
        next_address += len(code)
        yield address, code, parts[2].strip().split()[0]
    require(next_address == va + len(raw), "truncated disassembly")


def edge(raw, field):
    return field + 4 + struct.unpack("<i", raw)[0]


def reverse_witnesses(node, rows, frames, body, slots, fixed, previous):
    wanted = {r["start"] for r in rows if r["source_symbol"].startswith(DRIFT)}
    excluded = {r["start"] for r in rows} | previous
    _, _, _, locations, _, _ = C["load_node115_elf"](node)
    verified = {}
    eligible = 0
    with tempfile.TemporaryDirectory() as tmp:
        for va, end in sorted(frames.items()):
            if va in excluded or len(slots.get(va, [])) != 1:
                continue
            # Narrow the set to recursive callers without decoding any measured drift operand.
            raw = body(va)
            slot, = slots[va]
            if not any(edge(raw[i + 2:i + 6], va + i + 2) == slot
                       for i in range(len(raw) - 5) if raw[i:i + 2] == b"\xff\x15"):
                continue
            if not any(edge(raw[i + 1:i + 5], va + i + 1) in wanted
                       for i in range(len(raw) - 4) if raw[i] == 0xe8):
                continue
            eligible += 1
            calls, indirect, source_lines = [], defaultdict(list), []
            for address, code, op in decode(Path(tmp) / "caller.bin", va, raw):
                if op.startswith("call") and code[:1] == b"\xe8" and len(code) == 5:
                    target = edge(code[1:], address + 1)
                    if target in wanted:
                        calls.append((target, address))
                if op.startswith("call") and code[:2] == b"\xff\x15" and len(code) == 6:
                    indirect[edge(code[2:], address + 2)].append(address)
                if op.startswith("lea") and len(code) == 7 and code[1] == 0x8d and code[2] & 0xc7 == 5:
                    reference = edge(code[3:], address + 3)
                    if reference in locations:
                        source_lines.append((locations[reference], reference, address))
            require([t[0] for t in source_lines] == [PATH + ":77", PATH + ":71"],
                    "quicksort location signatures")
            (target, direct), = calls
            recursive, = indirect[slot]
            fmt, = indirect[fixed[FMT]]
            index, = indirect[fixed[INDEX]]
            require(source_lines[0][2] < fmt < source_lines[1][2] < index, "unexpected panic exits")
            require(target not in verified, "ambiguous reverse call")
            verified[target] = dict(caller=va, length=end - va, sha256=digest(raw), direct_call=direct,
                                    recursive_call=recursive, got=slot, locations=source_lines,
                                    panic_fmt_call=fmt, slice_index_fail_call=index)
    require(eligible == len(verified) == len(wanted) == 132, "incomplete reverse witnesses")
    return verified


def place(tpl, va, bindings):
    raw, fields = tpl
    code = bytearray(raw)
    for at, kind, add, name in fields:
        direct = name.startswith((PIVOT, SMALL, V["FINISH"])) or name == S["UNWIND"]
        require(kind == (4 if direct else 9) and add == -4 and raw[at:at + 4] == bytes(4),
                "unexpected source relocation")
        struct.pack_into("<i", code, at, bindings[name] + add - va - at)
    return bytes(code)


def helpers(templates, rows, frames, body, fixed):
    wanted = {f[3] for r in rows for f in templates[r["source_symbol"]][1]
              if f[3].startswith((SMALL, V["FINISH"]))}
    result = {}
    for name in sorted(wanted):
        tpl = templates[name]
        result[name] = sorted(v for v, end in frames.items()
                              if end - v == len(tpl[0]) and place(tpl, v, fixed) == body(v))
        require(result[name], "no complete helper for " + name)
    return result


def generate(deps, cc):
    node = S["NODE"].read_bytes()
    require(digest(node) == S["TARGET"], "node #115 digest")
    original = (A["COLL"] / "census.json").read_bytes()
    prior = (CORE / "linked-comparison.json").read_bytes()
    previous = json.loads(prior)
    require(previous["census_sha256"] == digest(original), "different original sort cohort")
    seen = {r["id"] for r in previous["records"]}
    skip = {r["quicksort_witness"]["start"] for r in previous["records"] if "quicksort_witness" in r}
    rows = [r for r in json.loads(original)["windows"] if r["source_symbol"].startswith(
        (PIVOT, DRIFT, SMALL, RESERVE)) and r["relocations"] and r["id"] not in seen]
    require(len(rows) == 241 and len(skip) == 369, "changed FDE cohort")
    templates = compile_templates(deps, rows)
    wrapper = A["rallocx_wrapper"](deps, cc)
    fixed, allocators, slots, frames, body, read = V["target"](node, wrapper)
    fixed.update(panic_bindings(slots, read))
    reverse = reverse_witnesses(node, rows, frames, body, slots, fixed, skip)
    full = helpers(templates, rows, frames, body, fixed)
    independent, search = bytearray(), bytearray()
    predicted, finite, selected = [], [], {}
    for row in rows:
        va, symbol = row["start"], row["source_symbol"]
        tpl = templates[symbol]
        names = [f[3] for f in tpl[1]]
        variable, = set(names) - fixed.keys()
        if symbol.startswith(DRIFT):
            require(variable.startswith(QUICK) and names.count(variable) == 4, "drift callbacks")
            quick = templates[variable]
            for name, kind in ((symbol, 4), (variable, 9), (FMT, 9), (INDEX, 9)):
                require(sum(f[1:] == (kind, -4, name) for f in quick[1]) == 1, "quicksort call graph")
            reverse[va].update(compiler_quicksort=variable, compiler_sha256=digest(quick[0]))
            address = reverse[va]["got"]
            method = "recursive caller"
            wrong = fixed["memcmp"]
        elif symbol.startswith(PIVOT):
            require(variable == symbol and names.count(symbol) == 3, "expected three self-calls")
            address = va
            method = "self-recursion"
            wrong = next(r["start"] for r in rows if r["source_symbol"].startswith(PIVOT) and r["start"] != va)
        elif symbol == RESERVE:
            require(variable.startswith(V["FINISH"]) and names.count(variable) == 1, "reserve callee")
            nearest = sorted((abs(v - va), v) for v in full[variable])
            require(nearest[0][0] < nearest[1][0], "tied finish_grow distances")
            address, wrong = nearest[0][1], nearest[1][1]
            method = "nearest finish_grow"
        else:
            require(symbol.startswith(SMALL) and variable.startswith(SMALL), "small-sort callee")
            options = {v: place(tpl, va, {**fixed, variable: v}) for v in full[variable]}
            if len(options) == 1:
                address, = options
                wrong = next(vs[0] for name, vs in full.items() if name.startswith(SMALL) and vs[0] != address)
                method = "single whole helper"
            else:
                target = read(row)
                address, = [v for v, candidate in options.items() if candidate == target]
                wrong = next(v for v in options if v != address)
                method = "finite search"
        linked = place(tpl, va, {**fixed, variable: address})
        control = place(tpl, va, {**fixed, variable: wrong})
        target = read(row)
        require(linked == target and control != target, f"comparison or control failed at {va:#x}")
        old = sum(a == b for a, b in zip(tpl[0], target))
        require(old == row["raw_equal_bytes"], "prior comparison changed")
        selected[symbol] = dict(sha256=digest(tpl[0]), fields=tpl[1])
        archive, items = (search, finite) if method == "finite search" else (independent, predicted)
        items.append(dict(id=row["id"], offset=len(archive), length=len(linked), sha256=digest(linked),
                          source_symbol=symbol, method=method, binding=address, before_raw_equal_bytes=old,
                          wrong_binding=wrong, wrong_binding_mismatches=sum(a != b for a, b in zip(control, target))))
        archive.extend(linked)
    require(len(predicted) == 218 and len(finite) == 23, "selection count")
    shared = dict(target_sha256=S["TARGET"], census_sha256=digest(original), previous_sha256=digest(prior))
    results = {}
    for prefix, code, records in (("linked", independent, predicted), ("finite", search, finite)):
        report = dict(**shared, bytes=len(code), linked_sha256=digest(code),
                      raw_equal_before=sum(r["before_raw_equal_bytes"] for r in records))
        if prefix == "linked":
            report.update(allocator_helpers=allocators, rallocx_object_sha256=digest(wrapper),
                          fixed_bindings=fixed, source_templates=selected, helper_candidates=full,
                          quicksort_witnesses=reverse)
        report["records"] = records
        results[prefix + "-code.bin"] = bytes(code)
        results[prefix + "-comparison.json"] = (json.dumps(report, indent=2) + "\n").encode()
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--deps", type=Path, help="saved collection census build artifacts")
    parser.add_argument("--cc", default="gcc")
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        deps = args.deps or C["rebuild_harness"](Path(tmp))
        result = generate(deps.resolve(), args.cc)
    for name, raw in result.items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(raw)
        else:
            require((HERE / name).read_bytes() == raw, f"{name} differs")
        print(digest(raw), name)


if __name__ == "__main__":
    main()
