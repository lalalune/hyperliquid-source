"""Build and inspect real rustc objects plus their --emit-relocs linked executables."""
import io
import os
from pathlib import Path
import re
import struct
import subprocess
import tempfile

from elftools.elf.elffile import ELFFile
from check_launch import (B, CALLS, HERE, HIGH, LENGTHS, LOW, ROLES, ROOT, SCOPE, SHA,
                          SHARD, callers, compare, comparison, edges, encode, inputs,
                          native_tables, refs, require, sha, shard, uw, validate_bindings)

BASE = ["rustc", "+1.95.0", "--edition=2021", "--crate-name=launch", "-Coverflow-checks=yes"]
OPT = ["--crate-type=bin", "-O", "-Clto=thin", "-Cllvm-args=-threads=1",
       "-Csave-temps", "-Clink-arg=-Wl,--emit-relocs"]
CFG = {LOW: ["-Ccodegen-units=16", "-Cllvm-args=-import-instr-limit=1250"],
       HIGH: ["-Ccodegen-units=16", "-Cllvm-args=-import-instr-limit=185"]}


def libraries(provided):
    if provided:
        deps = provided.resolve()
    else:
        out = ROOT / "work/exchange-launch"
        subprocess.run(["cargo", "+1.95.0", "build", "--offline", "--locked",
                        "--release", "-j1", "--manifest-path", B / "Cargo.toml",
                        "--target-dir", out], cwd=ROOT,
                       env={**os.environ, "CC": "gcc-13"}, check=True)
        deps = out / "release/deps"
    args = ["-L", f"dependency={deps}"]
    for name in ("rayon", "tikv_jemallocator"):
        lib, = deps.glob("lib" + name + "-*.rlib")
        args += ["--extern", f"{name}={lib}"]
    return args


def rust_tests(libs):
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        for opt in ["0", "3"]:
            print("offline Rust tests, opt-level", opt, flush=True)
            subprocess.run([*BASE, *libs, "--test", "-Copt-level=" + opt, HERE / "launch.rs"],
                           check=True, cwd=tmp)
            subprocess.run(["./launch", "--test-threads=1"], check=True, cwd=tmp)


class Linked:
    def __init__(self, elf):
        self.image = uw.Image(elf)
        e = ELFFile(io.BytesIO(elf))
        symbols = e.get_section_by_name(".symtab")
        self.functions = {s.name: (s["st_value"], s["st_size"]) for s in symbols.iter_symbols()
                          if s["st_info"]["type"] == "STT_FUNC" and s["st_size"]}
        self.entries = {r["r_offset"]: (r["r_info_type"], r["r_addend"],
                                       symbols.get_symbol(r["r_info_sym"])["st_value"])
                        for r in e.get_section_by_name(".rela.text").iter_relocations()}
        self.names = {r["r_offset"]: symbols.get_symbol(r["r_info_sym"]).name
                      for r in e.get_section_by_name(".rela.text").iter_relocations()
                      if r["r_info_type"] == 22}
        self.dynamic = {r["r_offset"]: r["r_addend"]
                        for r in e.get_section_by_name(".rela.dyn").iter_relocations()
                        if r["r_info"] == 8}

    def destination(self, address, kind):
        actual, addend, value = self.entries[address]
        require(actual == kind, "linked RELA kind")
        disp, = struct.unpack("<i", self.image.body(address, 4))
        dest = address + 4 + disp
        if kind == 9:
            require(addend == -4 and self.dynamic[dest] == value, "linked GOT")
        else:
            require(dest == value + addend + 4, "linked PC-relative destination")
        return dest


def compile_probe(libs, start, text):
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        dest = Path(tmp)
        (dest / "launch.rs").write_text(text)
        subprocess.run([*BASE, *libs, *OPT, *CFG[start], "launch.rs"], cwd=tmp, check=True)
        objects = [uw.Object(f.read_bytes()) for f in dest.glob("launch.launch.*.rcgu.o")
                   if b".text.launch\0" in f.read_bytes()]
        (obj, sec, pos, size), = [(o, sec, pos, size)
                                 for o in objects for names, sec, pos, size in o.functions()
                                 if "launch" in names]
        body = obj.section(sec)
        require(pos == 0 and size == len(body) and obj.section_name(sec) == ".text.launch",
                "complete STT_FUNC")
        linked = Linked((dest / "launch").read_bytes())
        return obj, sec, body, linked


def table_methods(t, o, symbol, table, linked, address):
    _, _, home, pos, _ = o.syms[symbol]
    layout = struct.pack("<5Q", 0, table["size"], table["align"], 0, 0)
    require(pos == 0 and o.section_name(home).startswith(".data.rel.ro")
            and o.section(home) == layout, "source vtable layout")
    expected = [m["slot"] for m in table["methods"]]
    require(sorted(o.relocations(home)) == expected ==
            [k for k in range(40) if address+k in linked.dynamic], "method positions")
    methods = []
    for slot, (kind, ref, addend) in sorted(o.relocations(home).items()):
        name = o.symbol(ref)
        role, observer = ROLES[slot]
        require((kind, addend) == (1, 0) and role in name, "R_X86_64_64 method")
        _, _, sec, off, _ = o.syms[ref]
        require(off == 0 and linked.functions[name] == (linked.dynamic[address+slot],
                len(o.section(sec))), "linked method")
        body = o.section(sec)
        ((k, (op, call, add)),) = o.relocations(sec).items()
        hook = o.symbol(call)
        require(op == 4 and add == -4 and observer in hook, "witness hook")
        entry = linked.dynamic[address+slot]
        require(linked.destination(entry + k, op) == linked.functions[hook][0]
                and uw.same_code(body, [(k, 4)], linked.image.body(entry, len(body))),
                "linked witness body")
        reg = "esi" if slot == 32 else "edi"
        moves = [ins.op_str for ins in t.disassemble(0, body) if ins.mnemonic == "mov"
                 and ins.op_str.startswith(reg + ", ")]
        require(len(moves) == 1 and int(moves[0].split(", ")[1], 0) == table["tag"],
                "witness type tag")
        methods.append(dict(slot=slot, symbol=name, hook=hook, tag=table["tag"]))
    return methods


def runtime_context(t, linked, source, target):
    """Callee checks only. The relaxed worker TLS displacement is build-specific."""
    b = t.body(target)
    n = len(b)
    code = linked.image.body(source, n)
    fields = [(at-source, op) for at, (op, _, _) in sorted(linked.entries.items())
              if source <= at < source+n]
    require(uw.same_code(code, [(k, 4) for k, _ in fields], b), "runtime callee bytes")
    result = dict(length=n, source_sha256=sha(code), linked_fields=fields)
    if target == 0x5bbd780:
        require(fields == [(12, 22)] and "WORKER_THREAD_STATE" in linked.names[source+12],
                "Rayon worker TLS")
        result.update(model_tls=code[12:16].hex(), target_tls=b[12:16].hex())
    else:
        require(target == 0x5bbc210 and [k for k, _ in fields] == list(refs(t, target, b)),
                "global registry fields")
    return result


def check_callback(t, image, linked, source, target):
    """Recheck the B dispatch result as an uncredited callee in this same executable."""
    a = target
    b = t.body(a)
    require(len(b) == linked.image.fdes[source]["end"] - source == 137, "callback extent")
    calls = [(34, 4, 0x5bbd780, "9call_once"), (56, 9, 0x64e4e70, "15global_registry"),
             (125, 4, 0x5b37320, "bridge_producer_consumer6helper")]
    code = linked.image.body(source, 137)
    edges = refs(t, a, b)
    require([k for k, _, _, _ in calls] == list(edges)
            == sorted(v-source for v in linked.entries if source <= v < source+len(code)),
            "callback operand fields")
    links = []
    for k, kind, address, token in calls:
        dst = linked.destination(source+k, kind)
        src = linked.dynamic[dst] if kind == 9 else dst
        name, = [n for n, (v, _) in linked.functions.items() if v == src and token in n]
        require(edges[k][1] == address, "callback native destination")
        fn = t.relative[address] if kind == 9 else address
        links.append(dict(offset=k, kind=kind, width=4, addend=-4, token=token,
                          native=hex(fn), native_sha256=sha(t.body(fn)),
                          target_size=len(t.body(fn)), source_size=linked.functions[name][1]))
        if fn in (0x5bbd780, 0x5bbc210):
            require(len(t.body(fn)) == linked.functions[name][1], "runtime callee extent")
            links[-1]["context"] = runtime_context(t, linked, src, fn)
    # The last callback edge reaches a bridge previously measured by #3910.
    # Preserve this build's negative comparison separately from the launcher.
    helper = t.body(fn)
    require(len(helper) == linked.functions[name][1] == 715, "bridge extent")
    relas = [dict(offset=at-src, width=4, kind=kind, addend=addend)
             for at, (kind, addend, _) in sorted(linked.entries.items()) if src <= at < src+715]
    require([r["offset"] for r in relas] == list(refs(t, fn, helper)), "bridge fields")
    built = linked.image.body(src, 715)
    result = compare(built, helper, relas)
    print("uncredited bridge", hex(fn), "outside mismatches",
          len(result["non_relocation_difference_offsets"]))
    links[-1].update(linked_sha256=sha(built), fields=relas, comparison=result)
    cmp = compare(code, b, links)
    require(cmp["relocation_qualified"], "callback code")
    unwind = uw.cause(linked.image.frame(source), image.frame(a))
    require(unwind in ("equal", "padding"), "callback unwind")
    print("uncredited callback", hex(a), "outside", cmp["non_relocation_bytes"],
          "unwind", unwind, "helper extents", [(r["source_size"], r["target_size"]) for r in links])
    return dict(links=links, comparison=cmp, unwind=unwind)


def measured(t, image, start, probe, offset):
    obj, sec, code, linked = probe
    src, length = linked.functions["launch"]
    require(length == len(code) == LENGTHS[start], "linked function length")
    fields = sorted(obj.relocations(sec).items())
    require([k for k, _ in fields] == sorted(k-src for k in linked.entries if src <= k < src+length),
            "complete linked fields")
    native = t.body(start)
    target_frame = image.frame(start)
    frame, linked_frame = obj.frame(sec, 0), linked.image.frame(src)
    require(not uw.differences(frame, target_frame) and not uw.differences(linked_frame, target_frame),
            "object, executable and node unwind")
    tables = native_tables(t, start)
    bindings = edges(t, start, tables)
    relocs = [dict(offset=k, width=4, kind=kind, addend=add)
              for k, (kind, _, add) in fields]
    metrics = comparison(t, start, code, relocs, bindings)
    masks = [(k, 4) for k, _ in fields]
    require(uw.same_code(code, masks, linked.image.body(src, length)), "linked byte changes")
    source_methods = []
    for table, (k, (kind, sym, _)) in zip(tables, fields[:45], strict=True):
        address = linked.destination(src+k, kind)
        source_methods.append(table_methods(t, obj, sym, table, linked, address))
    validate_bindings(tables, source_methods)
    calls = []
    for (k, (kind, sym, _)), (_, _, dest, fn, role) in zip(fields[45:], CALLS[start], strict=True):
        symbol = obj.symbol(sym)
        require(role in symbol, "external role")
        where = linked.destination(src+k, kind)
        actual = linked.dynamic[where] if kind == 9 else where
        spot, size = linked.functions[symbol]
        require(spot == actual, "linked callee identity")
        calls.append(dict(offset=k, operand=hex(dest), function=hex(fn), symbol=symbol,
                          sha256=sha(t.body(fn)), target_size=len(t.body(fn)), source_size=size))
        if fn in (0x5bbd780, 0x5bbc210):
            require(len(t.body(fn)) == size, "runtime callee extent")
            calls[-1]["context"] = runtime_context(t, linked, actual, fn)
        if start == HIGH:
            calls[-1]["callback"] = check_callback(t, image, linked, spot, fn)
    peers = [v for v, f in t.fdes.items() if f["end"] - v == length]
    hits = [v for v in peers if uw.same_code(code, masks, t.body(v))]
    require(hits == [start], "ambiguous full FDE")
    print(hex(start), length, "raw", metrics["raw_equal_bytes"], "qualified",
          metrics["non_relocation_bytes"], "peers", len(peers), "unique", list(map(hex, hits)),
          "callee lengths", [(c["source_size"], c["target_size"]) for c in calls])
    return dict(start=start, end=start+length, source_offset=offset, source_body_sha256=sha(code),
                target_body_sha256=sha(native), relocations=relocs, comparison=metrics,
                equal_length_fdes=len(peers), matches=list(map(hex, hits)),
                callers=callers(t, start), tables=tables, source_methods=source_methods,
                calls=calls, object_unwind=frame, linked_unwind=linked_frame,
                target_unwind=target_frame)


def controls(t, libs, start, source, code, row):
    native = t.body(start)
    relocs = row["relocations"]
    masks = [(r["offset"], 4) for r in relocs]
    covered = {k+i for k, _ in masks for i in range(4)}
    for pos in range(len(code)):
        changed = bytearray(native)
        changed[pos] ^= 1
        require(uw.same_code(code, masks, changed) == (pos in covered), "mask coverage")
    for k, _, dest in edges(t, start, row["tables"]):
        bad = bytearray(native)
        bad[k] ^= 1
        require(compare(code, bad, relocs)["relocation_qualified"] and
                refs(t, start, bad)[k][1] != dest, "changed destination")
    wrong = dict(row["object_unwind"], range=len(code)-1)
    require("range" in uw.differences(wrong, row["target_unwind"]), "short frame")
    swapped = row["source_methods"].copy()
    swapped[14], swapped[20] = swapped[20], swapped[14]
    try:
        validate_bindings(row["tables"], swapped)
    except ValueError as e:
        require(str(e) == "method role and tag", "wrong descriptor control")
    else:
        raise ValueError("same-role type substitution accepted")
    # Exchange two equal-typed projection arguments only. Keep Captures layout unchanged.
    original = "dispatch::group(out, [&[&c.locus], $(&[c.$field],)*])"
    labels = {i: name for table in row["tables"]
              for i, name in zip(table["ordinals"], table["labels"], strict=True)}
    labels[4], labels[5] = labels[5], labels[4]
    moved = ", ".join("&[c." + labels[i] + "]" for i in range(1, 59))
    require(source.count(original) == 1, "swap control input")
    mutant = source.replace(original, "dispatch::group(out, [&[&c.locus], " + moved + "])")
    _, _, bad, _ = compile_probe(libs, start, mutant)
    require(not uw.same_code(bad, masks, native), "swapped projection")
    print("checked all bytes and destinations, short FDE, swapped tags, reordered fields",
          len(bad), sha(bad))


def stable(data):
    # Path-dependent suffixes on rustc and ThinLTO symbols are not body bytes.
    ids = {}
    def identity(match):
        return ids.setdefault(match[0], f"@{len(ids)}".encode())
    return re.sub(rb"17h[0-9a-f]{16}E|\.llvm\.[0-9]+", identity, data)


def rebuild(t, options):
    libs = libraries(options.deps)
    rust_tests(libs)
    image = uw.Image(t.data)
    text = (HERE / "launch.rs").read_text()
    raw = bytearray()
    records = []
    for start in SCOPE:
        print("rustc flags", *BASE, *OPT, *CFG[start], flush=True)
        probe = compile_probe(libs, start, text)
        first = measured(t, image, start, probe, len(raw))
        second = compile_probe(libs, start, text)
        require(first == measured(t, image, start, second, len(raw)) and probe[2] == second[2],
                "independent build equality")
        controls(t, libs, start, text, probe[2], first)
        records.append(first)
        raw.extend(probe[2])
    files = {HERE / "bodies.bin": bytes(raw),
             HERE / "records.json": encode(dict(target_sha256=SHA, inputs=inputs(), records=records)),
             SHARD: encode(shard(records))}
    for file, data in files.items():
        if options.write:
            file.write_bytes(data)
        checked = file.read_bytes()
        require(data == checked or (file.name == "records.json" and stable(data) == stable(checked)),
                file.name)
        print(file.name, len(data), sha(data))
