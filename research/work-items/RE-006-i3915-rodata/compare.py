#!/usr/bin/env python3
"""RE-006 #3915. Recover orderbook read-only data from rebuilt Rust objects."""
import argparse
import bisect
import csv
import json
from itertools import groupby
from collections import Counter, defaultdict
from pathlib import Path
import re
import struct
import sys

import iced_x86 as x86

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = HERE.relative_to(ROOT).as_posix()
sys.path[:0] = [str(ROOT / "tools"), str(HERE.with_name("RE-002-node115-data-objects"))]
import objects
import scan
import dispatch
from byte_progress import compare_data, digest, load_registry, require
from fde_extents import fde_extents

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BASE = "7f21f18d2f99514a8d8d5c84635931ecb883bada"
EARLIER = "6f1628e49f4ed8b7069be7ae845d3c427ec3b7e0"
INVENTORY = "540456efba8cb704a9b9614bd9c6be8e1917f581"
PRIOR = "a5199099774e66c26771804b0416f80039e1d3f83d645ed5b630833290517c02"
EXTENSION = "4a1a77dadc0cb11790c5c8bbf0b617ab58c0797d"
SHARD = "research/data-windows/ob-rodata.json"
PAYLOAD = REL + "/compiled.bin"
REPORT = REL + "/records.json"
RELA32 = {2, 4, 9, 41, 42}
RO, RR = ".rodata", ".data.rel.ro"


def bounds(node, name):
    s = node.by[name]
    return s["address"], s["address"] + s["size"]


def inside(bounds, a, n):
    return n > 0 and bounds[0] <= a and a+n <= bounds[1]


def signed(b, i):
    return struct.unpack_from("<i", b, i)[0]


def u64(b, i):
    return struct.unpack_from("<Q", b, i)[0]


def decode(code, start):
    dec = x86.Decoder(64, code, ip=start)
    instructions, rip, fields = {}, {}, set()
    for ins in dec:
        if ins.is_invalid:
            raise ValueError(f"Invalid instruction at {ins.ip:#x}")
        instructions[ins.ip] = ins
        offsets = dec.get_constant_offsets(ins)
        if ins.is_ip_rel_memory_operand and offsets.displacement_size == 4:
            field = ins.ip - start + offsets.displacement_offset
            fields.add(field)
            rip[field] = ins
        if ins.op0_kind == x86.OpKind.NEAR_BRANCH64 and offsets.immediate_size == 4:
            fields.add(ins.ip - start + offsets.immediate_offset)
    return instructions, rip, fields


def same_code(code, relocations, raw):
    if len(code) != len(raw):
        return False
    last = 0
    for off, kind, _, _ in relocations:
        if (kind not in RELA32 or off < last or code[off:off+4] != bytes(4)
                or code[last:off] != raw[last:off]):
            return False
        last = off+4
    return code[last:] == raw[last:]


def unit(obj, section, pos, width=0):
    """Return one full merge unit or the full non-mergeable input section."""
    name, typ, flags, _, n, stride, alignment = obj.secs[section]
    if (not name.startswith(RO + ".") or typ != 1 or obj.rela(section)
            or not 0 <= pos < n or not alignment):
        return
    body = obj.body(section)
    if flags == objects.ALLOC:
        lo, hi, kind = 0, n, "literal"
    elif flags == objects.ALLOC | objects.MERGE and stride and n % stride == 0:
        lo = pos - pos % stride
        hi, kind = lo + stride, "pool"
    elif flags == objects.ALLOC | objects.MERGE | objects.STRINGS and stride == 1:
        lo = body.rfind(b"\0", 0, pos)+1
        hi, kind = body.find(b"\0", pos)+1, "format"
    else:
        return
    if hi <= pos or pos+width > hi:
        return
    return kind, lo, body[lo:hi]


def code_targets(obj, sec, fields, rip, f):
    """Pair PC32 displacements with effective input offsets and observed addresses."""
    for off, kind, sym, add in fields:
        if kind != 2 or off not in rip:
            continue
        ins = rip[off]
        _, _, _, section, value, _ = obj.syms[sym]
        if not 0 < section < len(obj.secs):
            continue
        pos = value + add + ins.next_ip - (f + off)
        if not 0 <= pos < obj.secs[section][4]:
            continue
        yield off, section, pos, value, add, ins


def switch(obj, sec, ro, refs, f, insns, rodata):
    """Link complete PC32 tables. Every subtable needs its own decoded LEA."""
    _, typ, flags, _, n, _, align = obj.secs[ro]
    cells = obj.rela(ro)
    if (not cells or typ != 1 or flags != objects.ALLOC or not align
            or n != len(cells)*4 or any(obj.body(ro))):
        return
    starts = set()
    bases = set()
    for off, _, pos, _, _, ins in refs:
        if ins.mnemonic != x86.Mnemonic.LEA or pos % 4:
            return
        starts.add(pos)
        bases.add(ins.ip_rel_memory_address - pos)
    if len(bases) != 1 or 0 not in starts:
        return
    base, = bases
    if base % align or not inside(rodata, base, n):
        return
    out, targets, sub = bytearray(), [], 0
    for i, (off, kind, sym, add) in enumerate(cells):
        _, _, _, text, value, _ = obj.syms[sym]
        if off != 4*i or kind != 2 or text != sec:
            return
        if off in starts:
            sub = off
        # S + A - P. A is the RELA addend from rustc, not the target delta.
        delta = f + value + add - (base + off)
        if base + sub + delta not in insns:
            return
        targets.append(base + sub + delta - f)
        out.extend(struct.pack("<i", delta))
    return base, bytes(out), dict(subtables=sorted(starts), case_offsets=targets)


def canonical(name):
    # Cargo fingerprints and Rust symbol hashes can encode build directory names.
    name = re.sub(r"(?<=/)[a-f0-9]{16}-[^.]+\.", "output.", name)
    name = re.sub(r"Cs[0-9a-zA-Z]+_(?=\d)", "Cs_", name)
    name = re.sub(r"-[0-9a-f]{16}(?=[.])", "", name)
    name = re.sub(r"\.[a-f0-9]{16}-cgu\.", ".cgu.", name)
    name = re.sub(r"\.Lanon\.[a-f0-9]{32}\.", ".Lanon.", name)
    name = re.sub(r"\.anon\.[a-f0-9]{32}\.(\d+)\.llvm\.\d+", r".anon.\1.llvm", name)
    return re.sub(r"17h[a-f0-9]{16}E$", "E", name)


def consumers(node):
    fdes = {r["start"]: r["end"] for r in fde_extents(node.data)[1] if r["section"] == ".text"}
    selected, groups = {}, defaultdict(list)
    with (HERE/"consumers.tsv").open() as stream:
        for r in csv.DictReader(stream, delimiter="\t"):
            f, e = int(r["start"], 16), int(r["end"], 16)
            require(f not in selected and fdes.get(f) == e, f"FDE at {f:#x}")
            selected[f] = r["selection"]
            raw = node.read(f, e-f)
            insns, rip, fields = decode(raw, f)
            groups[e-f, raw[0]].append((f, raw, insns, rip, fields))
    require(Counter(selected.values()) == {"inventory": 1547, "extension": 86, "Tif": 2},
            "consumer set")
    return selected, groups


def addresses(groups, selection, area):
    sites = defaultdict(list)
    for functions in groups.values():
        for f, raw, insns, rip, _ in functions:
            for off, ins in rip.items():
                p = ins.ip_rel_memory_address
                if inside(area, p, 1):
                    width = x86.MemorySizeExt.size(ins.memory_size)
                    sites[p].append((f, ins, width, selection[f]))
    # Replay the current inventory's LEA-only denominator, including interior starts.
    starts = sorted(p for p, users in sites.items()
                    if any(g == "inventory" and i.mnemonic == x86.Mnemonic.LEA for _, i, _, g in users))
    require(len(starts) == 1692 and digest("".join(f"{i:#x}\n" for i in starts).encode()) ==
            "d60fa1d0812f2181780e85d120efdaa05725528bfadd4a5bec214795b64fac7a",
            "inventory LEA addresses")
    current = sorted(p for p, users in sites.items()
                     if any(g != "Tif" and i.mnemonic == x86.Mnemonic.LEA for _, i, _, g in users))
    require(len(current) == 1740 and digest("".join(f"{i:#x}\n" for i in current).encode()) ==
            "d4b5116b29287987b544de6c7938510d3aec2286a0c7c52ed0aab353c9877f59",
            "extended inventory LEA addresses")
    return sites


def raw_site(node, ins):
    return dict(ip=hex(ins.ip), raw=node.read(ins.ip, ins.len).hex(), instruction=str(ins))


def index_old(node, snapshot=None):
    """Use the pre-registration .rodata intervals at INVENTORY, including inline rows."""
    if snapshot:
        values = json.loads(snapshot.read_bytes())
    else:
        windows = load_registry(ROOT, "research/data-windows.json")["data_windows"]
        values = sorted((r["address"], r["size"]) for r in windows
                        if r["target"] == "node115" and r["section"] == RO
                        and r["evidence"] != REPORT)
    require(digest(json.dumps(values, separators=(",", ":")).encode()) == PRIOR,
            "expected the inventory's registered intervals, see README for --prior")
    out, last = {}, 0
    for a, n in values:
        require(a >= last and inside(bounds(node, RO), a, n), "invalid prior window")
        out[a] = n
        last = a+n
    return out


def overlaps(starts, index, a, n):
    i = bisect.bisect_left(starts, a + n)
    return i > 0 and starts[i-1] + index[starts[i-1]] > a


def array_referents(node, obj, table, address, dyn, rodata, relro):
    """Return raw .rodata for promoted &str and &[&str] only after checking every slot."""
    name, typ, flags, _, size, _, align = obj.secs[table]
    links = obj.rela(table)
    if (typ != 1 or flags != 3 or not name.startswith(RR + ".") or align != 8
            or not 0 < len(links) <= 64 or size != 16*len(links)
            or address % align or not inside(relro, address, size)):
        return []
    raw = obj.body(table)
    if raw != node.read(address, size):
        return []
    result = []
    for i, (off, kind, sym, add) in enumerate(links):
        slot = address + off
        if (off != 16*i or kind != 1 or u64(raw, off) or slot+8 in dyn
                or slot not in dyn or dyn[slot][0] != 8):
            return []
        _, _, _, ro, value, _ = obj.syms[sym]
        size = u64(raw, off+8)
        a = dyn[slot][2]
        if not 0 < ro < len(obj.secs) or not inside(rodata, a, size):
            return []
        piece = unit(obj, ro, value+add, size)
        if not piece:
            return []
        kind, lo, body = piece
        if value+add != lo or len(body) != size or node.read(a, size) != body:
            return []
        try:
            body.decode("utf8")
        except UnicodeDecodeError:
            return []
        result.append((a, body, ro, lo, kind, off))
    return result


def object_files(out):
    """Only post-LTO or explicit --emit=obj Rust objects, never build-script outputs."""
    for file in sorted(out.rglob("*.o")):
        parts = file.relative_to(out).parts
        if "build" in parts or "no-opt" in file.name:
            continue
        if parts[0] in {"fixed", "lo10", "hi16"}:
            # The supplemental builds may run separately. Only these final
            # crate codegen units are inputs on either machine.
            if not re.fullmatch(r"(alt_state|fam_a)_decode_bin-.*\.(alt_state|fam_a)_decode-.*"
                                r"\.rcgu\.o\.rcgu\.o", file.name):
                continue
        if file.name.endswith(".rcgu.o.rcgu.o"):
            lib = file.name.split(".")[1].split("-")[0]
            if lib in {"std", "core", "alloc", "compiler_builtins", "libc", "gimli",
                       "object", "addr2line", "miniz_oxide", "rustc_demangle", "unwind"}:
                continue
        yield file


def objects_in(out):
    # A ThinLTO input can move a private literal to a sibling codegen unit.
    # Resolve only strong global definitions within that exact crate+hash.
    # Preserve the build's real names until this lookup has finished.
    def crate(path):
        return re.sub(r"(?<=-cgu\.)[0-9]+(?=\.rcgu\.o)", "*", str(path))

    for _, paths in groupby(object_files(out), key=crate):
        rows, definitions = [], defaultdict(list)
        for file in paths:
            for obj in objects.load([file]):
                path = canonical(str(file.relative_to(out)))
                rows.append((path, obj))
                for name, i in obj.globals.items():
                    _, typ, bind, ro, v, n = obj.syms[i]
                    if (typ, bind) == (1, 1) and n and name.startswith("anon."):
                        definitions[name].append((obj, ro, v, n, path))
        for path, obj in rows:
            yield path, obj, definitions


def linked_groups(obj, sec, fields, rip, f, definitions):
    grouped = defaultdict(list)
    for ref in code_targets(obj, sec, fields, rip, f):
        grouped[obj, ref[1], None].append(ref)
    for off, typ, sym, add in fields:
        if typ != 2 or off not in rip:
            continue
        key, _, bind, section, v, _ = obj.syms[sym]
        defs = definitions.get(key, [])
        if section or v or bind != 1 or len(defs) != 1:
            continue
        peer, ro, value, size, path = defs[0]
        ins = rip[off]
        pos = value + add + ins.next_ip - (f + off)
        part = unit(peer, ro, pos, x86.MemorySizeExt.size(ins.memory_size))
        if not part or part[1] != value or len(part[2]) != size:
            continue
        ref = off, ro, pos, value, add, ins
        grouped[peer, ro, path].append(ref)
    return grouped


def peer_checks(node, grouped, rodata, keep_all):
    """Check every resolvable literal for the *same* compiled function.

    A correct branch table can coexist with transposed Serde fields. Do not
    accept a table or a string from a pairing with a known sibling mismatch.
    """
    checked, disagreement = 0, []
    for (source, section, _), refs in grouped.items():
        if not source.secs[section][0].startswith(RO+".") or source.rela(section):
            continue
        for off, _, pos, _, _, ins in refs:
            part = unit(source, section, pos, x86.MemorySizeExt.size(ins.memory_size))
            if not part:
                continue
            _, lo, body = part
            a = ins.ip_rel_memory_address - pos + lo
            checked += 1
            if not inside(rodata, a, len(body)) or node.read(a, len(body)) != body:
                disagreement.append((ins.ip, a, body))
                if not keep_all:
                    return checked, disagreement
    return checked, disagreement


def rebuild(out, node, groups, dyn, prior, old):
    rodata, relro = bounds(node, RO), bounds(node, RR)
    candidates, rejected, controls = {}, Counter(), {}
    # A code-only match with the wrong labels is an explicit negative.
    plain = {0x196e3a0, 0x1991010, 0x3382be0, 0x4a356d0, 0x4b4cc00, 0x1e5b1f0, 0x4023a40}
    for path, obj, definitions in objects_in(out):
        for _, (name, _, _, sec, value, n) in obj.funcs:
            if value or obj.secs[sec][4] != n:
                continue
            code = obj.body(sec)
            wanted = groups.get((n, code[0]))
            if not wanted:
                continue
            fields = obj.rela(sec)
            for f, raw, insns, rip, operands in wanted:
                if (not same_code(code, fields, raw)
                        or any(off not in operands for off, *_ in fields)):
                    continue
                grouped = linked_groups(obj, sec, fields, rip, f, definitions)
                count, bad = peer_checks(node, grouped, rodata, f in plain)
                if bad:
                    rejected["different sibling literal"] += 1
                    if f in plain and path.startswith("book/"):
                        deltas = [dict(ip=hex(ip), address=hex(a), input=b.decode(),
                                       target=node.read(a, 1).decode())
                                  for ip, a, b in sorted(bad) if len(b) == 1]
                        if len(deltas) == len(bad):
                            control = dict(consumer=hex(f), object=path, symbol=canonical(name),
                                           code_sha256=digest(code), differences=deltas)
                            if f not in controls or control["symbol"] < controls[f]["symbol"]:
                                controls[f] = control
                    continue
                for (source, section, peer), refs in grouped.items():
                    section_name = source.secs[section][0]
                    is_table = section_name.startswith(RR + ".")
                    if not is_table and not section_name.startswith(RO + "."):
                        continue
                    for off, _, pos, v, add, ins in refs:
                        ptr = ins.ip_rel_memory_address
                        width = x86.MemorySizeExt.size(ins.memory_size)
                        choices = []
                        if is_table:
                            if pos or width or ins.mnemonic != x86.Mnemonic.LEA:
                                continue
                            entries = array_referents(node, obj, section, ptr, dyn, rodata, relro)
                            for a, body, ro, lo, unit_kind, slot in entries:
                                choices.append((a, body, ro, lo, "referent",
                                                dict(parent=hex(ptr), parent_slot=slot,
                                                     parent_slots=len(entries), unit=unit_kind,
                                                     parent_sha256=digest(obj.body(section)))))
                        elif source.rela(section):
                            if off != refs[0][0]:
                                continue
                            linked = switch(obj, sec, section, refs, f, insns, rodata)
                            if linked:
                                a, body, extra = linked
                                choices.append((a, body, section, 0, "switch", extra))
                        else:
                            part = unit(source, section, pos, width)
                            if part:
                                kind, lo, body = part
                                choices.append((ptr-pos+lo, body, section, lo, kind, {}))
                        for a, body, owner, lo, kind, extra in choices:
                            nbytes = len(body)
                            if (not inside(rodata, a, nbytes)
                                    or overlaps(old, prior, a, nbytes)):
                                continue
                            nm, _, flags, _, _, stride, align = source.secs[owner]
                            # Constant-pool entries are independently merged. Require
                            # the alignment guaranteed at the source entry offset.
                            if a % (min(align, lo & -lo) if lo else align):
                                continue
                            if body != node.read(a, nbytes):
                                rejected[kind] += 1
                                continue
                            # Capture a reproducible witness. This does not identify
                            # a unique consumer, symbol or original Rust type.
                            rank = (is_table, -len(code), f, ins.ip, path, canonical(name))
                            k = (a, nbytes)
                            if k in candidates and candidates[k][0] <= rank:
                                continue
                            require(not same_code(bytes([code[0]^1])+code[1:], fields, raw),
                                    "code corruption escaped")
                            require(not same_code(code[:-1], fields, raw), "short code accepted")
                            require(signed(raw, off) == ptr - pos + v + add - (f + off),
                                    "incorrect PC32 equation")
                            evidence = dict(method="matched-consumer", kind=kind,
                                consumer=hex(f), end=hex(f+len(code)), object=path,
                                symbol=canonical(name), code_sha256=digest(code),
                                target_code_sha256=digest(raw), code_relocations=len(fields),
                                checked_direct_literal_operands=count,
                                code_raw_equal=sum(u == v for u, v in zip(code, raw)),
                                field=off, symbol_offset=v, addend=add, operand=hex(ptr),
                                input_offset=pos, section=canonical(nm), offset=lo,
                                entsize=stride, flags=flags, align=align,
                                **raw_site(node, ins), **extra)
                            if peer:
                                evidence["definition"] = peer
                            candidates[k] = rank, body, evidence
    print("direct and pointer candidates", len(candidates))
    print("discarded different literal or table pairings", dict(sorted(rejected.items())))
    require(controls.keys() == plain, "missing name-swap negatives")
    for f, item in controls.items():
        actual = sorted((d["input"], d["target"]) for d in item["differences"])
        wanted = [("i", "m")] if f in (0x1e5b1f0, 0x4023a40) else [("n", "t")]*2+[("t", "n")]*2
        require(actual == wanted, f"unexpected negative at {f:#x}")
    return candidates, [controls[f] for f in sorted(controls)]


def fragment(insns, ip, count):
    trace = []
    for _ in range(count):
        ins = insns[ip]
        trace.append(ins)
        ip = ins.next_ip
    return trace


def projected(out, node, groups, direct, dyn):
    """Projections have independent object bytes but no full function equality claim."""
    obj, = objects.load([out/"anchors.o"])
    code = {f: insns for rows in groups.values() for f, _, insns, _, _ in rows}
    rows = {}

    def symbol(name):
        _, _, _, s, v, size = obj.syms[obj.globals[name]]
        require(v == 0 and size == obj.secs[s][4], "partial projection")
        return s

    def emit(a, name, kind, ro, offset, body, **proof):
        require(not obj.rela(ro) and node.read(a, len(body)) == body, "projection mismatch")
        require(inside(bounds(node, RO), a, len(body)), "projection section")
        rows[a, len(body)] = ((False, 0), body, dict(method="projection", kind=kind,
            object=obj.name, symbol=name, section=canonical(obj.secs[ro][0]),
            offset=offset, **proof))

    # Both fixed-identity tests use a 16-byte vector and a 4-byte tail.
    for name, starts in (("USER_FF", (0x5f7170, 0x93e30b)), ("USER_EE", (0x5f7184, 0x93eb11))):
        section = symbol(name)
        data = obj.body(section)
        require(len(data) == 20, "fixed identity extent")
        for a in starts:
            proof = []
            for f, ins, size, _ in direct[a]:
                trace = fragment(code[f], ins.ip, 9)
                require([i.mnemonic for i in trace] == [
                    x86.Mnemonic.MOVDQU, x86.Mnemonic.MOVD, x86.Mnemonic.MOVD,
                    x86.Mnemonic.PCMPEQB, x86.Mnemonic.PCMPEQB, x86.Mnemonic.PAND,
                    x86.Mnemonic.PMOVMSKB, x86.Mnemonic.CMP,
                    x86.Mnemonic.JE if name == "USER_FF" else x86.Mnemonic.JNE],
                    "identity comparison")
                require(size == 16 and trace[2].ip_rel_memory_address == a+16
                        and x86.MemorySizeExt.size(trace[2].memory_size) == 4
                        and trace[7].immediate32 == 65535
                        and trace[1].memory_base == trace[3].memory_base == x86.Register.RSP
                        and trace[1].memory_displacement == trace[3].memory_displacement+16,
                        "identity lanes")
                proof.append(dict(consumer=hex(f), ip=hex(ins.ip),
                    raw=node.read(ins.ip, trace[-1].next_ip-ins.ip).hex(),
                    tail_ip=hex(trace[2].ip), branch=hex(trace[-1].near_branch_target)))
            require(len(proof) == (1 if a < 0x600000 else 2), "identity copies")
            emit(a, name, "user", section, 0, data, sites=proof)

    # The Rust order-book codec supplies names and lengths simultaneously.
    name_section = symbol("TIF_NAMES")
    lengths = symbol("TIF_LENGTHS")
    names = obj.body(name_section)
    sizes = obj.body(lengths)
    require(len(sizes) == 40 and len(names) == 80 and len(obj.rela(name_section)) == 5,
            "Tif domain")
    pointers = 0x6433d50
    slots = []
    for i, (off, typ, sym, add) in enumerate(obj.rela(name_section)):
        _, _, _, ro, value, _ = obj.syms[sym]
        n = u64(sizes, 8*i)
        require((off, typ, u64(names, off), u64(names, off+8)) == (16*i, 1, 0, n),
                "Tif name stride")
        slot = pointers + 8*i
        require(dyn[slot][0] == 8 and node.read(slot, 8) == bytes(8), "Tif pointer")
        dest = dyn[slot][2]
        _, lo, data = unit(obj, ro, value+add, n)
        require(lo == value+add and len(data) == n and node.read(dest, n) == data,
                "Tif referent")
        slots.append(dict(address=hex(dest), name=data.decode(), size=n))
    sites = []
    for f, ins, _, _ in direct[0x5f2648]:
        trace = fragment(code[f], ins.ip, 4)
        require(trace[2].ip_rel_memory_address == pointers and
                [i.mnemonic for i in trace] == [x86.Mnemonic.LEA, x86.Mnemonic.MOV]*2
                and trace[1].memory_index == trace[3].memory_index
                and trace[1].memory_base == trace[3].memory_base
                and trace[1].memory_index_scale == trace[3].memory_index_scale,
                "Tif parallel lookup")
        sites.append(dict(consumer=hex(f), ip=hex(ins.ip),
                          raw=node.read(ins.ip, trace[-1].next_ip-ins.ip).hex()))
    require(len(sites) == 3, "Tif xrefs")
    emit(0x5f2648, "TIF_LENGTHS", "lengths", lengths, 0, sizes,
         pointer_table=hex(pointers), slots=slots, sites=sites)

    for name, constants, filename, line, panic_slot, endpoint in (
        ("crossed", (0x43f060,), "mod.rs", 1153, 0x64df6b8, 0x1680e80),
        ("check_reduce_only", (0x5ed6b6, 0x937ff2), "impl_insert_order.rs", 197,
         0x64df730, 0x1680e60),
    ):
        section = symbol(name)
        _, rip, _ = decode(obj.body(section), 0)
        ref, = [r for r in code_targets(obj, section, obj.rela(section), rip, 0)
                if obj.secs[r[1]][0].startswith(RO + ".")]
        field, ro, pos, _, _, _ = ref
        _, lo, data = unit(obj, ro, pos)
        require(pos == lo, "diagnostic reference")
        for a in constants:
            proof = []
            for f, ins, _, _ in direct[a]:
                trace = fragment(code[f], ins.ip, 4)
                loc = trace[1].ip_rel_memory_address
                path_size, where, column = struct.unpack("<QII", node.read(loc+8, 16))
                require(dyn[loc][0] == 8 and node.read(dyn[loc][2], path_size) ==
                        ("l1/src/book/book/" + filename).encode()
                        and (where, column) == (line, 17), "diagnostic location")
                require(ins.mnemonic == x86.Mnemonic.LEA and ins.op0_register == x86.Register.RDI
                        and trace[1].op0_register == x86.Register.RDX
                        and trace[3].mnemonic == x86.Mnemonic.CALL
                        and trace[3].ip_rel_memory_address == panic_slot
                        and dyn[panic_slot][0] == 8 and dyn[panic_slot][2] == endpoint,
                        "diagnostic call")
                if name == "check_reduce_only":
                    require(trace[2].op0_register == x86.Register.ESI and
                            trace[2].immediate32 == len(data), "assertion length")
                else:
                    require(trace[2].op0_register == x86.Register.RSI and data.count(b"\xc0") == 3,
                            "format arguments")
                proof.append(dict(consumer=hex(f), ip=hex(ins.ip), location=hex(loc),
                    raw=node.read(ins.ip, trace[-1].next_ip-ins.ip).hex()))
            require(len(proof) == (2 if a == 0x5ed6b6 else 4), "diagnostic copies")
            emit(a, name, "diagnostic", ro, lo, data, sites=proof,
                 field=field, input_offset=pos, source_line=line, callee=hex(endpoint))

    # Rust's empty map initializer points at a shared control group. Only
    # its referent is in scope. Require the full dynamic initializer shape.
    sec = symbol("new_tracker")
    initializers = {obj.syms[s][3] for _, k, s, _ in obj.rela(sec) if k == 2}
    table, = initializers
    (off, kind, sym, add), = obj.rela(table)
    require(obj.body(table) == bytes(32) and (off, kind) == (0, 1), "map initializer")
    _, _, _, ro, value, _ = obj.syms[sym]
    _, lo, data = unit(obj, ro, value+add)
    initial = [0x641f960, 0x6422a30, 0x6464f10, 0x649a358]
    a = 0x450150
    for slot in initial:
        require(dyn[slot][0] == 8 and dyn[slot][2] == a and
                node.read(slot, 32) == obj.body(table) and
                all(slot+i not in dyn for i in (8, 16, 24)), "map comparison")
    require(len(data) == 16 and len(direct[a]) == 3, "control group shape")
    emit(a, "new_tracker", "control", ro, lo, data, parents=list(map(hex, initial)),
         sites=[raw_site(node, i) for _, i, _, _ in direct[a]])
    obj, = objects.load([out/"projections.o"])

    def inputs(section):
        _, rip, _ = decode(obj.body(section), 0)
        refs = []
        for field, ro, pos, _, _, _ in code_targets(obj, section, obj.rela(section), rip, 0):
            piece = unit(obj, ro, pos)
            if piece:
                _, lo, body = piece
                require(pos == lo, "interior input in projection")
                refs.append((ro, lo, body, field))
        return refs

    # Seven references use the separate quantity scale. In each, the index is a
    # zero-extended byte and the addressed element is the divisor.
    (ro, lo, data, field), = inputs(symbol("scaled"))
    a = 0x60d448
    require(len(data) == 256*8 and len(direct[a]) == 7, "quantity scale")
    require(data == node.read(0x5ed748, len(data)) == node.read(0x91b7c0, len(data)),
            "disagreeing scale copies")
    sites = []
    for f, ins, _, _ in direct[a]:
        seq = list(code[f].values())
        i = next(j for j, t in enumerate(seq) if t.ip == ins.ip)
        divide = seq[i+1]
        index = divide.memory_index
        require(ins.mnemonic == x86.Mnemonic.LEA and divide.mnemonic == x86.Mnemonic.DIVSD
                and divide.memory_base == ins.op0_register and divide.memory_index_scale == 8
                and divide.memory_displacement == 0 and index in (x86.Register.RAX, x86.Register.RCX),
                "quantity divisor")
        reg = x86.Register.EAX if index == x86.Register.RAX else x86.Register.ECX
        src = next(j for j in reversed(seq[i-20:i])
                   if j.op0_register in (reg, index) and j.mnemonic != x86.Mnemonic.CMP)
        # Check explicit and implicit register writes, including the low byte.
        factory = x86.InstructionInfoFactory()
        for step in seq[i-20:i+1]:
            if step.ip <= src.ip:
                continue
            for used in factory.info(step).used_registers():
                if x86.RegisterExt.full_register(used.register) == index:
                    require(used.access in (x86.OpAccess.READ, x86.OpAccess.COND_READ),
                            f"exponent clobbered at {step.ip:#x} {step}")
        require(src.mnemonic == x86.Mnemonic.MOVZX and src.op0_register == reg
                and x86.MemorySizeExt.size(src.memory_size) == 1
                and src.memory_displacement in (29, 72), "byte exponent")
        sites.append(dict(consumer=hex(f), ip=hex(ins.ip), source=hex(src.ip),
                          displacement=src.memory_displacement,
                          raw=node.read(src.ip, divide.next_ip-src.ip).hex()))
    emit(a, "scaled", "scale", ro, lo, data, field=field, sites=sites)

    labels = inputs(symbol("direction"))
    require(len(labels) == 2, "condition names")
    sites = []
    for f, ins, _, _ in direct[0x5ed71e]:
        trace = fragment(code[f], ins.ip, 6)
        require([i.mnemonic for i in trace] == [x86.Mnemonic.LEA, x86.Mnemonic.LEA,
                x86.Mnemonic.TEST, x86.Mnemonic.CMOVNE, x86.Mnemonic.MOV, x86.Mnemonic.MOV]
                and trace[1].ip_rel_memory_address == 0x5ed723 and trace[2].immediate8 == 1
                and trace[3].op1_register == ins.op0_register
                and trace[1].op0_register == trace[3].op0_register == trace[4].op1_register
                and trace[4].memory_base == trace[5].memory_base == x86.Register.RSP
                and trace[5].memory_displacement == trace[4].memory_displacement+8
                and trace[5].immediate32 == 5, "conditional slice")
        sites.append(dict(consumer=hex(f), ip=hex(ins.ip), other_ip=hex(trace[1].ip),
                          raw=node.read(ins.ip, trace[-1].next_ip-ins.ip).hex()))
    require(len(sites) == len(direct[0x5ed723]) == 2, "direction pairs")
    for a, (ro, lo, data, field) in zip((0x5ed71e, 0x5ed723), labels, strict=True):
        require(len(data) == 5, "direction width")
        emit(a, "direction", "direction", ro, lo, data, field=field, sites=sites)

    # A Rust &str has a length operand. A compiled format string has an
    # argument-list pointer instead. Validate the distinct panic entry points.
    deque = "/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/alloc/src/collections/vec_deque/mod.rs"
    for name, a, file, line, column, count, slot, end in (
        ("vacant", 0x4339b2, "l1/src/slab/slab.rs", 78, 21, 4, 0x64df6b8, 0x1680e80),
        ("index", 0x5ee15f, "base/src/l1_map/entry.rs", 64, 17, 5, 0x64df770, 0x1680bd0),
        ("index", 0x9171a2, "base/src/l1_map/entry.rs", 64, 17, 4, 0x64df770, 0x1680bd0),
        ("checked", 0x5ee1af, "l1/src/book/level.rs", 32, 54, 11, 0x64df6a0, 0x1680c30),
        ("checked", 0x7c95fa, "l1/src/dex_registry/perp_dex.rs", 34, 33, 12, 0x64df6a0, 0x1680c30),
        ("checked", 0x91f9eb, "l1/src/book/level.rs", 32, 54, 17, 0x64df6a0, 0x1680c30),
        ("swap", 0x457ee0, deque, 971, 9, 4, 0x64df730, 0x1680e60),
    ):
        refs = inputs(symbol(name))
        require(len(refs) == (2 if name == "swap" else 1), "diagnostic inputs")
        ro, lo, data, field = refs[0]
        sites = []
        for f, ins, _, _ in direct[a]:
            trace = fragment(code[f], ins.ip, 6 if name == "checked" else 4)
            loc = trace[2 if name == "checked" else 1]
            ptr = loc.ip_rel_memory_address
            coord = (60, 13) if a == 0x9171a2 and ptr == 0x649cbf0 else (line, column)
            if a == 0x7c95fa and ptr == 0x6483e08:
                coord = (29, 29)
            require(ins.mnemonic == loc.mnemonic == x86.Mnemonic.LEA
                    and ins.op0_register == x86.Register.RDI
                    and loc.op0_register == (x86.Register.R8 if name == "checked" else x86.Register.RDX)
                    and dyn[ptr][0] == 8 and node.read(dyn[ptr][2], len(file)) == file.encode()
                    and struct.unpack("<QII", node.read(ptr+8, 16)) == (len(file), *coord),
                    f"diagnostic location {ins.ip:#x} {loc}, {node.read(dyn[ptr][2], len(file))!r}")
            require(trace[-1].mnemonic == x86.Mnemonic.CALL
                    and trace[-1].ip_rel_memory_address == slot
                    and dyn[slot][0] == 8 and dyn[slot][2] == end, "diagnostic endpoint")
            arg = trace[-2]
            if name == "vacant":
                require(arg.mnemonic == x86.Mnemonic.LEA and arg.op0_register == x86.Register.RSI
                        and data.count(b"\xc0") == 1, "one format argument")
            else:
                require(arg.mnemonic == x86.Mnemonic.MOV and arg.op0_register == x86.Register.ESI
                        and arg.immediate32 == len(data), "diagnostic slice length")
            sites.append(dict(consumer=hex(f), ip=hex(ins.ip), location=hex(ptr),
                              source_line=coord[0], source_column=coord[1],
                              raw=node.read(ins.ip, trace[-1].next_ip-ins.ip).hex()))
        require(len(sites) == count, "diagnostic copies")
        if a == 0x7c95fa:
            require(sum(r["source_line"] == 29 for r in sites) == 1, "alternate registry path")
        if a == 0x9171a2:
            require(sum(r["source_line"] == 60 for r in sites) == 2, "alternate map path")
        emit(a, name, "diagnostic", ro, lo, data, field=field,
             source_file=file, callee=hex(end), sites=sites)

    method, = [sec for _, (name, _, _, sec, _, _) in obj.funcs if "option..Option" in name]
    labels = inputs(method)
    branch = code[0x25fe820]
    require(branch[0x25fe835].immediate8 == 5 and branch[0x25fe839].near_branch_target == 0x25fe862,
            "Option<Tif> niche branch")
    for a, (ro, lo, data, field) in zip((0x45a0c0, 0x459fb0), labels, strict=True):
        (f, ins, _, _), = direct[a]
        load, length = fragment(code[f], ins.ip, 2)
        require(f == 0x25fe820 and load.op0_register == x86.Register.RSI
                and length.op0_register == x86.Register.EDX and length.immediate32 == len(data) == 4,
                "Option label width")
        emit(a, "option", "option", ro, lo, data, field=field,
             sites=[dict(consumer=hex(f), ip=hex(ins.ip),
                         raw=node.read(ins.ip, length.next_ip-ins.ip).hex())])
    return rows


def classify(a, data):
    # The allocation follows one proven reference. Generic dependency constants
    # do not count toward first-party ownership.
    if a == 0x457ee0:
        return "rust-alloc"
    if a in (0x45a0c0, 0x459fb0):
        return "rust-core"
    if a == 0x450150:
        return "rust-std"
    if data in (b"}", b"\n"):
        return "vendored-crates"
    if data.startswith((b"called \x60Result::unwrap()", b"called \x60Option::unwrap()",
                        b"a formatting trait implementation", b"index out of bounds")):
        return "rust-core"
    if (a in (0x4325c4, 0x43351a, 0x446a6b, 0x44f07a)
            or data.startswith((b"field index ", b"variant index ", b"invalid Duration"))):
        return "vendored-crates"
    return None


def trial(node, direct, sources, prior, old, dyn, controls):
    indexed = {}
    for (a, size), (_, body, details) in sorted(sources.items()):
        require(size == len(body) and not overlaps(old, prior, a, size), f"overlap at {a:#x}")
        if indexed:
            prev = next(reversed(indexed))
            require(prev+len(indexed[prev][0]) <= a, "candidate overlap")
        indexed[a] = body, details

    payload, shard, records, stats = bytearray(), [], [], Counter()
    kinds, tagged = Counter(), Counter()
    starts = sorted(indexed)
    ranges = {a: len(t[0]) for a, t in indexed.items()}
    sites = ["address\tselection\tuses\tconsumer\tfirst_site\tfirst_width\tcoverage\twindow_start"]
    dynamic = {addr: (k, add) for addr, (k, _, add) in dyn.items()
               if node.section(addr) == RO}
    for a, (body, details) in indexed.items():
        n = len(body)
        target = node.read(a, n)
        result = compare_data(body, target, [], dynamic, a)
        require(result["raw_equal"] and result["relocation_bytes"] == 0,
                f"raw comparison at {a:#x}")
        for i in sorted({0, n//2, n-1}):
            bad = bytearray(body)
            bad[i] ^= 1
            require(compare_data(bad, target, [], dynamic, a)["raw_difference_offsets"] == [i],
                    "failed corruption detection")
            stats["bit_flips_rejected"] += 1
        for changed in (body[:-1], body+b"\0"):
            try:
                compare_data(changed, target, [], dynamic, a)
            except ValueError:
                stats["wrong_extents_rejected"] += 1
            else:
                raise ValueError("comparison accepted changed extent")
        # Shared pools can contain repeated neighboring bytes. Keep the
        # ambiguous shifts, instead of crediting value equality as unique placement.
        same_shifts = [i for i in (-1, 1) if node.read(a+i, n) == body]
        stats["same_payload_neighbor_shifts"] += len(same_shifts)
        if "definition" in details:
            stats["sibling_definitions"] += 1
        if "corroborating_projection" in details:
            stats["corroborating_projections"] += 1
        kind = details["kind"]
        if kind == "switch":
            stats["switch_cells"] += n//4
            stats["switch_subtables"] += len(details["subtables"])
        if kind == "dispatch":
            stats["dispatch_cells"] += n//4
            stats["dispatch_permutations_rejected"] += details["rejected_permutations"]
        if kind in ("switch", "dispatch"):
            for i in range(0, n, 4):
                wrong = bytearray(body)
                struct.pack_into("<i", wrong, i, signed(body, i)+1)
                result = compare_data(wrong, target, [], dynamic, a)
                offsets = result["raw_difference_offsets"]
                require(offsets and all(i <= j < i+4 for j in offsets), "changed case")
                stats["case_shifts_rejected"] += 1
        if details["method"] == "matched-consumer":
            stats["matched_consumer_witnesses"] += 1
            f = int(details["consumer"], 16)
            ip = int(details["ip"], 16)
            off = f + details["field"] - ip
            raw = bytes.fromhex(details["raw"])
            require(raw == node.read(ip, len(raw)), "instruction")
            # A moved RELA field may still normalize. Require the actual decoded
            # destination independently of payload equality.
            wrong = bytearray(raw)
            struct.pack_into("<i", wrong, off, signed(wrong, off)+1)
            shifted = x86.Decoder(64, wrong, ip=ip).decode()
            require(shifted.ip_rel_memory_address == int(details["operand"], 16)+1,
                    "mutated displacement not detected")
            stats["operand_shifts_detected"] += 1
        else:
            stats["projection_witnesses"] += 1
        objhash = digest(body)
        records.append(dict(address=hex(a), size=n, source_offset=len(payload), sha256=objhash,
                            equal_neighbor_shifts=same_shifts, **details))
        if details["method"] == "matched-consumer":
            label = "Orderbook " + kind + " via " + details["ip"]
            basis = {
                "switch": "Complete linked PC32 section and local instruction targets",
                "referent": "Complete promoted Rust string via all-verified pointer-length array",
                "literal": "Complete input section at decoded PC32 reference",
                "pool": "One complete ELF SHF_MERGE entry at decoded PC32 reference",
                "format": "One complete ELF SHF_STRINGS unit including its terminator",
            }[kind]
        else:
            label = "Orderbook " + details["symbol"] + " via " + details["sites"][0]["ip"]
            basis = {
                "dispatch": "Full rustc enum switch linked at branch-effect placements",
                "scale": "Rust array of 256 powers and byte-indexed double divisions",
                "direction": "Rust direction and two complete pointer-length selections",
                "option": "Rust Option debug labels and four-byte writes in Tif formatter",
                "user": "Rust system-user address and paired 16+4 byte loads",
                "diagnostic": "Complete Rust assertion or format template, all callsites checked",
                "lengths": "Compiled Tif codec lengths and five resolved name pointers",
                "control": "One Rust control group from four 32-byte empty map initializers",
            }[kind]
        row = dict(id=f"node115-i3915-rodata-{a:x}", component="orderbook", target="node115",
                   label=label, section=RO, address=a, size=n, target_body_sha256=digest(target),
                   source=dict(path=PAYLOAD, encoding="binary", offset=len(payload), length=n,
                               body_sha256=objhash),
                   source_kind="rustc 1.95.0 " + ("linked PC32 cases" if kind in ("switch", "dispatch")
                                                else "raw Rust input data"),
                   boundary_basis=basis, evidence=REPORT, relocations=None)
        tag = classify(a, body)
        if tag:
            row["dependency"] = tag
        tagged[tag or "orderbook"] += 1
        kinds[kind] += 1
        shard.append(row)
        payload.extend(body)
    for p, users in sorted(direct.items()):
        def is_inventory(item):
            return item[3] == "inventory"
        if any(is_inventory(t) and t[1].mnemonic == x86.Mnemonic.LEA for t in users):
            family = "inventory"
        elif any(t[3] == "extension" and t[1].mnemonic == x86.Mnemonic.LEA for t in users):
            family = "extension"
        elif any(t[3] != "Tif" for t in users):
            family = "loads"
        else:
            family = "Tif"
        if overlaps(starts, ranges, p, 1):
            what, base = "new", starts[bisect.bisect_right(starts, p)-1]
        elif overlaps(old, prior, p, 1):
            what, base = "prior", old[bisect.bisect_right(old, p)-1]
        else:
            what, base = "open", None
        stats[f"{family}_{what}"] += 1
        f, ins, width, _ = min(users, key=lambda t: (t[0], t[1].ip, t[2]))
        sites.append("\t".join([hex(p), family, str(len(users)), hex(f), hex(ins.ip),
                                str(width), what, "-" if base is None else hex(base)]))
    metrics = dict(objects=len(indexed), bytes=len(payload), raw_equal=len(indexed),
                   raw_equal_bytes=len(payload), masked_bytes=0, normalized_only=0, unequal=0,
                   distinct_values=len({r["sha256"] for r in records}),
                   matched_consumers=len({r["consumer"] for r in records if "consumer" in r}),
                   pointer_tables=len({r["parent"] for r in records if "parent" in r}),
                   allocation=dict(sorted(tagged.items())), kinds=dict(sorted(kinds.items())),
                   **dict(sorted(stats.items())))
    report = dict(target_sha256=SHA, source_commit=BASE, supplement_commit=EXTENSION,
                  inventory_commit=INVENTORY, earlier_commit=EARLIER, prior_sha256=PRIOR,
                  toolchain="rustc 1.95.0",
                  consumers_sha256=digest((HERE/"consumers.tsv").read_bytes()),
                  payload_sha256=digest(payload), metrics=metrics,
                  rejected_label_pairings=controls, objects=records)
    index = dict(schema_version=1, windows=[], data_windows=shard)
    return {REPORT: (json.dumps(report, indent=1)+"\n").encode(), PAYLOAD: bytes(payload),
            SHARD: (json.dumps(index, separators=(",", ":"))+"\n").encode(),
            REL+"/sites.tsv": ("\n".join(sites)+"\n").encode()}


def compare(out, node, groups, direct, dyn, prior):
    old = sorted(prior)
    candidates, controls = rebuild(out, node, groups, dyn, prior, old)
    # Projection site-count controls are defined on the earlier 1,547 consumers.
    original = {a: [u for u in users if u[3] != "extension"] for a, users in direct.items()}
    checks = projected(out, node, groups, original, dyn)
    checks.update(dispatch.tables(out, node, groups, direct))
    for k, item in checks.items():
        if overlaps(old, prior, *k):
            continue
        if k in candidates:
            require(item[1] == candidates[k][1], "disagreeing builds")
            candidates[k][2]["corroborating_projection"] = item[2]
        else:
            candidates[k] = item
    return trial(node, direct, candidates, prior, old, dyn, controls)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("a", type=Path)
    parser.add_argument("b", type=Path)
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--prior", type=Path, help="canonical pre-registration intervals")
    opt = parser.parse_args()
    require(opt.a.resolve() != opt.b.resolve(), "two distinct build roots required")
    node = scan.Node()
    require(digest(node.data) == SHA, "not #115")
    selection, groups = consumers(node)
    direct = addresses(groups, selection, bounds(node, RO))
    dyn, prior = node.relocations(), index_old(node, opt.prior)
    print("RE-006 #3915 orderbook Linux x86-64 node #115", SHA)
    print("base", BASE)
    print("FDE consumers", len(selection), "distinct RIP .rodata addresses", len(direct))
    first = compare(opt.a, node, groups, direct, dyn, prior)
    second = compare(opt.b, node, groups, direct, dyn, prior)
    for name, data in first.items():
        require(data == second[name], "two-build discrepancy in " + name)
    print("Two independently compiled object trees agree, including metadata.")
    for name, data in first.items():
        path = ROOT / name
        if opt.write:
            path.write_bytes(data)
        require(path.read_bytes() == data, "replay mismatch in " + name)
        print(digest(data), name)
    report = json.loads(first[REPORT])
    print(json.dumps(report["metrics"], indent=1))
    print("No data masks. Rejected wrong extents and bit flips. Equal neighboring values retained.")


if __name__ == "__main__":
    main()
