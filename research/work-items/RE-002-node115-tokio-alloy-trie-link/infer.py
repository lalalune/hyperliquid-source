"""Resolve compiler symbols using ELF structure and a field-blind FDE scan."""
from collections import defaultdict
import importlib.util
import io
import json
from pathlib import Path
import struct

from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("Use Python without -O")

HERE = Path(__file__).resolve().parent
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
VT = Path("research/work-items/RE-002-node115-tokio-error-vtables/compare.py")
from hashlib import sha256
assert sha256(VT.read_bytes()).hexdigest() == "ec6678576e635266a696e61f50b971d788af380287a4912d7ca3d9714bc52936"
spec = importlib.util.spec_from_file_location("vt", VT)
vt = importlib.util.module_from_spec(spec)
spec.loader.exec_module(vt)

# Match the emitted symbols, with no node addresses and no instruction operands.
ROLES = {
    "storage": "21storage_root_unhashed17h",
    "genesis": "GenesisAccount$GT$$u20$for$u20$alloy_trie..account",
    "entries": "vec..spec_from_iter..SpecFromIter",
    "builder_drop": "58drop_in_place$LT$alloy_trie..hash_builder",
    "tracking_drop": "74drop_in_place$LT$alloy_trie..proof..retainer",
    "proof_drop": "91drop_in_place$LT$core..option..Option$LT$alloy_trie..proof..retainer",
    "sort_main": "8unstable7ipnsort17h",
    "sort_quick": "8unstable9quicksort9quicksort17h",
    "sort_heap": "8unstable8heapsort8heapsort17h",
    "arc_drop": "9drop_slow17h",
}


def compiler(folder):
    rows = vt.objects(folder.glob("*.o"), lambda name: 1 if name.startswith("_") else None)
    units = {m["symbol"]: (m, c) for m, c in rows}
    selected = {}
    for role, token in ROLES.items():
        name, = [n for n, (m, _) in units.items()
                 if token in n and m["object"].startswith("run.liballoy_genesis.")]
        selected[role] = name
    used = set(selected.values())
    for n in selected.values():
        for f in units[n][0]["relocations"]:
            name = f["symbol"].removeprefix(".text.")
            if name in units:
                used.add(name)
    return selected, {n: units[n] for n in sorted(used)}


def locate(t, selected, units, poison):
    sizes = defaultdict(list)
    base = t.text["sh_addr"]
    for u, end in t.frames.items():
        if base <= u < end <= base + t.text["sh_size"]:
            sizes[end-u].append(u)
    candidates = {}
    for name, (m, code) in units.items():
        fields = vt.bare(m["relocations"])
        mask = {j for f in fields for j in range(f["offset"], f["offset"] + 4)}
        assert len(mask) == 4 * len(fields)
        hits = []
        for u in sizes[len(code)]:
            # Replace every potential operand before testing any candidate.
            buf = bytearray(t.body(u))
            for j in mask:
                buf[j] = poison
            if all(code[i] == b for i, b in enumerate(buf) if i not in mask):
                hits.append(u)
        assert hits, name
        candidates[name] = sorted(hits)
    center, = candidates[selected["storage"]]
    choices = {}
    for name, hits in candidates.items():
        distances = sorted((abs(u-center), u) for u in hits)
        assert len(hits) == 1 or distances[0][0] < distances[1][0]
        choices[name] = distances[0][1]
    # The three adjacent drop sections in the genesis CGU are aligned in order.
    drops = ["builder_drop", "tracking_drop", "proof_drop"]
    for a, b in zip(drops, drops[1:]):
        start = choices[selected[a]]
        assert (t.frames[start] + 15) & -16 == choices[selected[b]]
    return choices, candidates


def aligned(t, data, align):
    buf, base = t.ro.data(), t.ro["sh_addr"]
    pos = buf.find(data)
    while pos >= 0:
        if (base + pos) % align == 0:
            yield base + pos
        pos = buf.find(data, pos + 1)


def descriptor(t, elf, symbol, payload):
    relsec, = [r for r in elf.iter_sections()
               if r["sh_type"] == "SHT_RELA" and r["sh_info"] == symbol["st_shndx"]]
    rel, = list(relsec.iter_relocations())
    assert (rel["r_offset"], rel["r_addend"], rel["r_info_type"]) == (0, 0, 1)
    child = elf.get_section_by_name(".symtab").get_symbol(rel["r_info_sym"])
    _, size, line, col = struct.unpack("<QQII", payload)
    source = elf.get_section(child["st_shndx"]).data()
    name = source[child["st_value"]:child["st_value"]+size]
    assert name == b"keccak-asm-0.1.8/src/state.rs"
    suffix = name.replace(b"-0.1.8/", b"/")
    hits = []
    for p, ref in t.rel.items():
        if not t.ro["sh_addr"] <= ref < t.ro["sh_addr"]+t.ro["sh_size"]:
            continue
        if not t.dr["sh_addr"] <= p <= t.dr["sh_addr"]+t.dr["sh_size"]-24:
            continue
        n, r, c = struct.unpack("<QII", t.read(t.dr, p+8, 16))
        if (r, c) == (line, col) and len(suffix) <= n <= 512:
            if t.read(t.ro, ref, n).endswith(b"/"+suffix):
                hits.append(p)
    addr, = hits
    return addr, dict(file=suffix.decode(), line=line, column=col)


def constants(t, folder, selected, units):
    files = {p.name: ELFFile(io.BytesIO(p.read_bytes())) for p in sorted(folder.glob("*.o"))}
    resolved, unique32, zero = {}, [], []
    for role, name in selected.items():
        m = units[name][0]
        for f in m["relocations"]:
            token = f["symbol"]
            key = (role, token)
            if f["kind"] != 2 or token.removeprefix(".text.") in units or key in resolved:
                continue
            choices = [files[m["object"]]] if token.startswith(".L") else list(files.values())
            (elf, sym), = [(e, sym) for e in choices
                           for sym in (e.get_section_by_name(".symtab").get_symbol_by_name(token) or [])
                           if isinstance(sym["st_shndx"], int)]
            section = elf.get_section(sym["st_shndx"])
            start = sym["st_value"]
            size = sym["st_size"] or section["sh_entsize"]
            payload = section.data()[start:start+size]
            if section.name.startswith(".data.rel.ro."):
                resolved[key] = descriptor(t, elf, sym, payload)
            else:
                assert len(payload) == size and section.name == f".rodata.cst{size}" and size in (16, 32)
                assert section["sh_entsize"] == size and size % section["sh_addralign"] == 0
                if payload == bytes(32):
                    zero.append(key)
                    continue
                addr, = aligned(t, payload, size)
                resolved[key] = addr, dict(aligned=size, value=payload.hex())
                if size == 32:
                    unique32.append(addr)
    # Find the null cst32 entry inside the merged pool delimited by the two
    # distinct cst32 anchors from the genesis conversion.
    low, high = sorted(unique32)
    key, = set(zero)
    addr, = [p for p in aligned(t, bytes(32), 32) if low < p < high]
    resolved[key] = addr, dict(aligned=32, value=bytes(32).hex(), bounds=[low, high])
    return resolved


def bindings(t):
    anchors = json.loads(vt.get(HERE / "anchors.json", "fe1ff408c558b1b6f791debf2adcbe1fca297c47c43ab8e09a870df9e8637161"))
    names = {}
    for token, item in anchors.items():
        u = item["start"]
        assert token in item["label"] and t.frames[u] == item["end"]
        assert vt.digest(t.body(u)) == item["body_sha256"]
        names[token.replace("_rjem_", "_rjem_je_")] = u
    elf = ELFFile(io.BytesIO(t.raw))
    symbols = elf.get_section_by_name(".dynsym")
    got = elf.get_section_by_name(".got")
    slots = defaultdict(list)
    for slot, dst in t.rel.items():
        if got["sh_addr"] <= slot < got["sh_addr"]+got["sh_size"]:
            slots[dst].append(slot)
    dyn = {}
    for rel in elf.get_section_by_name(".rela.dyn").iter_relocations():
        if rel["r_info_type"] == 6:
            token = symbols.get_symbol(rel["r_info_sym"]).name
            if token in ("memcpy", "memset", "memcmp"):
                assert token not in dyn
                dyn[token] = rel["r_offset"]
    resume, = [r["r_offset"] for r in elf.get_section_by_name(".rela.plt").iter_relocations()
               if r["r_info_type"] == 7 and symbols.get_symbol(r["r_info_sym"]).name == "_Unwind_Resume"]
    plt = elf.get_section_by_name(".plt")
    targets = []
    for j in range(0, plt["sh_size"], 16):
        pc = plt["sh_addr"] + j
        insn = t.read(plt, pc, 6)
        if insn[:2] == b"\xff\x25" and pc+6+struct.unpack_from("<i", insn, 2)[0] == resume:
            targets.append(pc)
    stub, = targets
    return names, slots, dyn, stub


def infer(t, folder):
    selected, units = compiler(folder)
    where, counts = locate(t, selected, units, 0)
    assert (where, counts) == locate(t, selected, units, 255)
    data = constants(t, folder, selected, units)
    known, slots, imports, resume = bindings(t)
    plan, sources = [], []
    for role, name in sorted(selected.items(), key=lambda item: where[item[1]]):
        meta, code = units[name]
        row = dict(role=role, symbol=name, start=where[name], size=len(code),
                   input_sha256=vt.digest(code), fields=[])
        for f in meta["relocations"]:
            field = dict(f)
            x = f["symbol"].removeprefix(".text.")
            if x in where:
                addr = where[x]
                field["basis"] = "compiler"
            elif x in imports:
                assert f["kind"] == 9
                field.update(address=imports[x], got_value=0, basis="GLOB_DAT")
                row["fields"].append(field)
                continue
            elif x == "_Unwind_Resume":
                addr = resume
                field["basis"] = "PLT"
            elif (role, x) in data:
                addr, field["basis"] = data[role, x]
            else:
                token, = [n for n in known if n in x]
                addr = known[token]
                field["basis"] = token
            if f["kind"] == 9:
                field["got_value"] = addr
                addr, = slots[addr]
            field["address"] = addr
            row["fields"].append(field)
        plan.append(row)
        sources.append(code)
    refs = {n: dict(address=where[n], candidates=counts[n]) for n in where}
    return plan, sources, refs
