"""Rebuild the node #115 collection growth calls from whole compiler sections."""
import argparse
from collections import defaultdict
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
A = runpy.run_path(str(HERE.parent / "RE-002-node115-alloc-vector-link" / "rebuild.py"))
C = A["CENSUS"]
STD = HERE.parent / "RE-002-node115-std-census"
digest, require = A["digest"], A["require"]
VEC = "_ZN5alloc11collections9vec_deque21VecDeque$LT$T$C$A$GT$"
GROW, PUSH = VEC + "4grow17h", VEC + "13push_back_mut17h"
RAW = "_ZN5alloc7raw_vec19RawVec$LT$T$C$A$GT$8grow_one17h"
FINISH = "_ZN5alloc7raw_vec20RawVecInner$LT$A$GT$11finish_grow17h"
STD_RAW = "_RNvMs3_NtCslNYArtu3iFV_5alloc7raw_vecINtB5_6RawVecINtNtB7_3vec3VechEE8grow_oneCsjrHSEGnQ3l9_3std"
STD_FINISH = "_RNvMs4_NtCslNYArtu3iFV_5alloc7raw_vecNtB5_11RawVecInner11finish_growCsjrHSEGnQ3l9_3std"
ERROR = "_RNvNtCslNYArtu3iFV_5alloc7raw_vec12handle_error"


def rebuild(tmp):
    harness = tmp / "harness"
    shutil.copytree(A["COLL"] / "harness", harness)
    root = harness / "lib_coll/src"
    lib = root / "lib.rs"
    lib.write_text(re.sub(r"^(pub mod (sort|btree);|    (sort|btree)::run_.*)\n", "",
                          lib.read_text(encoding="utf-8"), flags=re.MULTILINE), encoding="utf-8")
    vd = root / "vd.rs"
    entry = "pub fn run_vd(n: usize) {\n"
    extra = "".join(f"    ex_vd::<CopyU32<{n}>>(n);\n" for n in (2, 8, 12, 14))
    vd.write_text(vd.read_text(encoding="utf-8").replace(entry, entry + extra), encoding="utf-8")
    env = dict(os.environ, RUSTFLAGS="-C save-temps", CARGO_TARGET_DIR=str(tmp / "build"))
    env.setdefault("CARGO_BUILD_JOBS", "4")
    subprocess.run(["cargo", "+1.95.0", "build", "--manifest-path", harness / "Cargo.toml",
                    "--release", "--target", "x86_64-unknown-linux-gnu", "--offline", "--locked"],
                   env=env, check=True)
    return tmp / "build/x86_64-unknown-linux-gnu/release/deps"


def sources(deps, rows):
    wanted = {r["source_body_sha256"] for r in rows if r["source_symbol"].startswith((GROW, PUSH))}
    result = {}
    for path in sorted(deps.glob("*hl_w12_coll*.rcgu.o.rcgu.o")):
        obj = path.read_bytes()
        if not obj.startswith(b"\x7fELF") or b"alloc" not in obj:
            continue
        symbols = []
        for aliases, raw, fields in C["object_functions_xindex"](obj):
            names = [re.sub(r"\.llvm\.\d+$", "", s) for s in aliases]
            if any(s in (STD_RAW, STD_FINISH) or s.startswith((RAW, FINISH))
                   or s.startswith((GROW, PUSH)) and digest(raw) in wanted for s in names):
                symbols.append((names, raw, fields))
        if not symbols:
            continue
        relocations = A["names_by_function"](obj, {n for names, _, _ in symbols for n in names})
        for names, raw, original in symbols:
            primary, = [n for n in names if n in relocations]
            fields = relocations[primary]
            require([f[:3] for f in fields] == sorted(original), "inconsistent compiler fields")
            if primary == STD_RAW and fields[0][3] == "":
                # The relocation names a local section through STT_SECTION.
                dump = subprocess.check_output(["objdump", "-r", "-j", ".text.unlikely." + primary,
                                                path], text=True)
                expected = (r"^0*3b\s+R_X86_64_PLT32\s+\.text\.unlikely\." + re.escape(STD_FINISH)
                            + r"-0x0*4\s*$")
                require(re.search(expected, dump, re.M), "std finish_grow section")
                fields[0] = (*fields[0][:3], STD_FINISH)
            for name in names:
                require(name not in result, "duplicate symbol in saved objects")
                result[name] = raw, fields
    for row in rows:
        raw, fields = result[row["source_symbol"]]
        require(digest(raw) == row["source_body_sha256"] and len(raw) == row["bytes"],
                "original collection template")
        require([f[:3] for f in fields] == [(r["offset"], r["type"], r["addend"])
                                            for r in row["relocations"]], "original relocation shape")
    return result


def target(node, wrapper):
    read, fixed, helpers = A["index_node"](node, wrapper)
    std = json.loads((STD / "census.json").read_bytes())["records"]
    error, = [r for r in std if r["symbol"] == ERROR]
    offset = error["source_offset"]
    object_code = (STD / "bodies.bin").read_bytes()[offset:offset + error["end"] - error["start"]]
    require(digest(object_code) == error["source_body_sha256"] and
            C["compare"](object_code, read(error), error["relocations"])["relocation_qualified"],
            "sysroot handle_error anchor")
    sections = {s["name"]: s for s in C["sections"](node)}
    got, rel, text = [sections[k] for k in (".got", ".rela.dyn", ".text")]
    slots = defaultdict(list)
    table = node[rel["offset"]:rel["offset"] + rel["size"]]
    for slot, info, addend in struct.iter_unpack("<QQq", table):
        if info == 8 and got["address"] <= slot < got["address"] + got["size"]:
            slots[addend].append(slot)
    fixed[ERROR], = slots[error["start"]]
    frames = {x["start"]: x["end"] for x in C["fde_extents"](node)[1] if x["section"] == ".text"}
    shift = text["offset"] - text["address"]

    def body(va):
        return node[va + shift:frames[va] + shift]

    return fixed, helpers, slots, frames, body, read


def place(template, va, fixed, address=None):
    raw, fields = template
    out = bytearray(raw)
    for offset, kind, add, name in fields:
        expected = 4 if name.startswith(FINISH) or name == STD_FINISH else 9
        require(kind == expected and add == -4 and raw[offset:offset + 4] == bytes(4),
                "source field contract")
        symbol = fixed.get(name, address)
        struct.pack_into("<i", out, offset, symbol + add - (va + offset))
    return bytes(out)


def helpers_and_slots(templates, fixed, slots, frames, body):
    by_length = defaultdict(list)
    for va, end in frames.items():
        by_length[end - va].append(va)
    known = defaultdict(list)
    finish, raw = {}, {}
    for name, tpl in sorted(templates.items()):
        if not name.startswith(FINISH) and name != STD_FINISH:
            continue
        require({f[3] for f in tpl[1]} == {"_rjem_malloc", "_rjem_mallocx",
                                          "_rjem_realloc", "_rjem_rallocx"}, "allocator references")
        for va in by_length[len(tpl[0])]:
            linked = place(tpl, va, fixed)
            if linked == body(va):
                known[name].append(va)
                finish[va] = dict(symbol=name, sha256=digest(linked))
    for name, tpl in sorted(templates.items()):
        if not name.startswith(RAW) and name != STD_RAW and not name.endswith("8grow_oneCsjrHSEGnQ3l9_3std"):
            continue
        callee = tpl[1][0][3]
        require(len(tpl[1]) == 2 and tpl[1][1][3] == ERROR and known[callee], "grow_one references")
        for va in by_length[len(tpl[0])]:
            # Choose a unique nearest complete same-symbol specialization before reading the call.
            nearby = sorted((abs(v - va), v) for v in known[callee])
            if len(nearby) > 1 and nearby[0][0] == nearby[1][0]:
                continue
            dest = nearby[0][1]
            linked = place(tpl, va, fixed, dest)
            if linked == body(va):
                known[name].append(va)
                rec = raw.setdefault(va, dict(aliases=[], sha256=digest(linked),
                                              finish=dest, got=sorted(slots[va])))
                require(rec["finish"] == dest, "different finish_grow addresses")
                rec["aliases"].append(name)
    return known, finish, raw


def choices(templates, known, slots, prefix):
    # A slot may have multiple source aliases. Its one RELATIVE addend is fixed by the loader.
    result = defaultdict(lambda: defaultdict(list))
    for name, (raw, fields) in sorted(templates.items()):
        if not name.startswith(prefix):
            continue
        expect = ["memmove", "memcpy"] if prefix == GROW else []
        require([f[3] for f in fields[1:]] == expect, "additional growth imports")
        for helper in known[fields[0][3]]:
            for slot in slots[helper]:
                result[digest(raw)][slot].append(name)
    return result


def predict(growth, candidates, slots, body, occupied):
    """Predict bindings before reading the measured VecDeque bodies."""
    predictions = {}
    incoming = {s: va for va, ss in slots.items() for s in ss}
    witnesses = []

    def call(va, offset):
        require(va not in occupied, "measured caller as witness")
        raw = body(va)
        require(raw[offset - 2:offset] == b"\xff\x15", "held-out indirect call")
        slot = va + offset + 4 + struct.unpack_from("<i", raw, offset)[0]
        witnesses.append(dict(caller=va, length=len(raw), sha256=digest(raw),
                              field=offset, slot=slot, callee=incoming[slot]))
        return slot

    def options(va):
        return candidates[growth[va]["source_body_sha256"]]

    # A caller can use both the deque and its corresponding allocation helper.
    for va, first, second in ((0x1547530, 593, 903), (0x16635b0, 4951, 7340)):
        deque = incoming[call(va, first)]
        slot = call(va, second)
        require(slot in options(deque), "co-occurrence")
        predictions[deque] = slot, "shared caller"

    # Discover adjacent singleton imports, with a real call from another FDE to the deque.
    for va, offset in ((0x2ee0080, 43), (0x476ad70, 43), (0x5cfac60, 117)):
        slot = call(va, offset)
        deque = incoming[slot]
        require(slots[deque] == [slot] and slot + 8 in options(deque), "adjacent helper")
        predictions[deque] = slot + 8, "adjacent GOT entry"

    # In this object region, the order of new GOT entries follows the order of first use.
    # Anchor it on both sides and on every interleaved held-out growth FDE.
    before, after = call(0x57ef980, 43), call(0x5824c60, 304)
    boundaries = (0x57fd660, 0x57fdcc0, 0x57fe470, 0x57fe7a0, 0x57fea20, 0x57ff100,
                  0x57ff6a0, 0x57ff870, 0x57ffaf0, 0x57ffef0, 0x57fff90, 0x58000c0, 0x5800900)
    anchors = {call(v, 13): v for v in boundaries}
    require(len(anchors) == len(boundaries) and
            list(anchors) == sorted(anchors) and before < min(anchors) < max(anchors) < after,
            "GOT witnesses out of order")
    group = sorted(v for v in growth if 0x57fc900 <= v < 0x5800ff0)
    free = [s for s in range(before + 8, after, 8) if s not in anchors]
    require(len(free) == 44 and len(group) == 89, "GOT group changed")
    possible = {s: [v for v in group if s in options(v)
                    and all((s < k) == (v < p) for k, p in anchors.items())] for s in free}

    def bounds(reverse):
        result = {}
        previous = None
        for slot in reversed(free) if reverse else free:
            eligible = [v for v in possible[slot] if previous is None or
                        (v < previous if reverse else v > previous)]
            require(eligible, "no complete monotone assignment")
            previous = (max if reverse else min)(eligible)
            result[slot] = previous
        return result

    low, high = bounds(False), bounds(True)
    for slot in free:
        if low[slot] == high[slot]:
            predictions[low[slot]] = slot, "forced by GOT order"
    return predictions, witnesses, {s: [low[s], high[s]] for s in free}


def generate(deps, cc):
    node = (C["ROOT"] / C["TARGET"]).read_bytes()
    require(digest(node) == A["TARGET"], "node #115 digest")
    census = (A["COLL"] / "census.json").read_bytes()
    rows = [r for r in json.loads(census)["windows"] if r["source_symbol"].startswith((RAW, GROW, PUSH))]
    require(len(rows) == 286 and all(r["dependency"] == "rust-alloc" for r in rows), "cohort")
    templates = sources(deps, rows)
    wrapper = A["rallocx_wrapper"](deps, cc)
    fixed, allocators, slots, frames, body, read = target(node, wrapper)
    known, finish, raw = helpers_and_slots(templates, fixed, slots, frames, body)
    growth = {r["start"]: r for r in rows if r["source_symbol"].startswith(GROW)}
    require(len(growth) == 205 and len(finish) == 38 and len(raw) == 85, "helper coverage")
    options = choices(templates, known, slots, GROW)
    predictions, witnesses, bounds = predict(growth, options, slots, body, {r["start"] for r in rows})
    archive, finite = bytearray(), bytearray()
    records, search, failures = [], [], []
    incoming = {s: va for va, ss in slots.items() for s in ss}

    def record(row, aliases, address, linked, native, method, trial_count):
        symbol = row["source_symbol"] if row["source_symbol"] in aliases else aliases[0]
        tpl = templates[symbol]
        before = sum(a == b for a, b in zip(tpl[0], native))
        require(before == row["raw_equal_bytes"], "original comparison differs")
        if symbol.startswith(RAW):
            wrong = next(v for v in known[tpl[1][0][3]] if v != address)
        else:
            wrong = next((q for q in slots[incoming[address]] if q != address), fixed["memcmp"])
        control = place(tpl, row["start"], fixed, wrong)
        require(control != native and linked == native, "raw comparison or wrong-binding control")
        code, items = (finite, search) if method == "finite search" else (archive, records)
        items.append(dict(id=row["id"], offset=len(code), length=len(linked), sha256=digest(linked),
                          source_symbol=symbol, all_matching_symbols=aliases, method=method,
                          binding=address, candidates=trial_count, before_raw_equal_bytes=before,
                          wrong_binding=wrong, wrong_binding_mismatches=sum(a != b for a, b in zip(control, native))))
        code.extend(linked)

    for row in rows:
        symbol, va = row["source_symbol"], row["start"]
        if not symbol.startswith(RAW):
            continue
        nearest = min(known[templates[symbol][1][0][3]], key=lambda v: abs(v - va))
        linked = place(templates[symbol], va, fixed, nearest)
        native = read(row)
        if linked != native:
            failures.append(dict(id=row["id"], prediction=nearest, predicted_sha256=digest(linked),
                                 target_sha256=digest(native),
                                 mismatch_offsets=[i for i in range(len(native)) if native[i] != linked[i]]))
            continue
        require(symbol in raw[va]["aliases"] and nearest == raw[va]["finish"], "nearest helper")
        record(row, [symbol], nearest, linked, native, "nearest verified finish_grow", 1)

    def test(row, table, prediction=None):
        va = row["start"]
        cand = table[row["source_body_sha256"]]
        trials = {}
        for slot, names in sorted(cand.items()):
            variants = {place(templates[name], va, fixed, slot) for name in names}
            require(len(variants) == 1, "distinct bodies assigned to one slot")
            trials[slot], = variants
        require(trials and len(set(trials.values())) == len(trials), "duplicate placements")
        # A simple proximity rule is tested on the same candidates as a negative baseline.
        nearby = min(trials, key=lambda q: (abs(incoming[q] - va), q))
        native = read(row)
        hit, = [slot for slot, code in trials.items() if code == native]
        names = cand[hit]
        method = "finite search"
        if prediction is not None:
            predicted, method = prediction
            require(predicted == hit, f"prediction failed for {row['id']}")
        record(row, names, hit, trials[hit], native, method, len(trials))
        item = (search if method == "finite search" else records)[-1]
        item.update(nearest_helper_first_slot=nearby,
                    nearest_helper_mismatches=sum(a != b for a, b in zip(trials[nearby], native)))
        for name in names:
            known[name].append(va)

    for va, row in growth.items():
        test(row, options, predictions.get(va))

    # A registered push_back_mut can refer to a deque outside the collection census.
    # Scan those held-out same-size FDEs separately. They receive no additional credit.
    extra = {}
    potential = {f[0][3] for name, (_, f) in templates.items() if name.startswith(PUSH)}
    for name in sorted(potential):
        tpl = templates[name]
        for va, end in frames.items():
            if va in growth or end - va != len(tpl[0]) or not slots.get(va):
                continue
            for slot, names in options[digest(tpl[0])].items():
                if name in names and place(tpl, va, fixed, slot) == body(va):
                    extra.setdefault(va, []).append(name)
                    known[name].append(va)
    pushes = choices(templates, known, slots, PUSH)
    for row in rows:
        if row["source_symbol"].startswith(PUSH):
            test(row, pushes)
    require(len(records) == 109 and len(search) == 170 and len(failures) == 7, "comparison counts")
    require(len({r["id"] for r in records + search + failures}) == len(rows), "duplicate comparisons")
    metadata = dict(target_sha256=A["TARGET"], census_sha256=digest(census))
    independent = dict(**metadata, bytes=len(archive), linked_sha256=digest(archive),
                       raw_equal_before=sum(r["before_raw_equal_bytes"] for r in records),
                       allocator_helpers=allocators, rallocx_object_sha256=digest(wrapper), fixed_bindings=fixed,
                       source_templates={s: dict(sha256=digest(t[0]), fields=t[1])
                                         for s, t in sorted(templates.items())},
                       finish_grow=finish, grow_one=raw, witnesses=witnesses, order_bounds=bounds,
                       growth_candidates=options, deferred=failures, records=records)
    diagnostic = dict(**metadata, bytes=len(finite), linked_sha256=digest(finite),
                      raw_equal_before=sum(r["before_raw_equal_bytes"] for r in search),
                      extra_push_helpers=extra, push_candidates=pushes, records=search)

    def encode(x):
        return (json.dumps(x, indent=2) + "\n").encode()

    return {"linked-code.bin": bytes(archive), "linked-comparison.json": encode(independent),
            "finite-code.bin": bytes(finite), "finite-comparison.json": encode(diagnostic)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--deps", type=Path, help="saved deps from this packet's modified harness")
    parser.add_argument("--cc", default="gcc")
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        deps = args.deps or rebuild(Path(tmp))
        result = generate(deps.resolve(), args.cc)
    for name, raw in result.items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(raw)
        else:
            require((HERE / name).read_bytes() == raw, f"{name} differs")
        print(digest(raw), name)


if __name__ == "__main__":
    main()
