"""Link Wave 20 A sequence and tuple readers in Linux x86-64 node #115."""
import argparse
import itertools
from bisect import bisect_right
from collections import Counter, defaultdict
import json
import mmap
import os
import re
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile


HERE = Path(__file__).resolve().parent
L = runpy.run_path(str(HERE.parent / "RE-002-node115-clap-alloc-roles-link/rebuild.py"))
TARGET, digest, require, symbol, relocations = [L[k] for k in
    ("TARGET", "digest", "require", "symbol", "relocations")]
P = runpy.run_path(str(HERE.parent / "RE-002-node115-clap-randomstate-tls-link/rebuild.py"))
check_registry, link = (P[k] for k in ("check_registry", "link"))
PROJECTS = [
    (20, "a", "aaebff4a36571d91375785c830b7bcd00037b7fa5657696b110949b7ed4f2ed6"),
]


def project(base, wave, name):
    return base / f"RE-005-node115-wave{wave}-serde-json-{name}-census" / "harness"


def build(base, out):
    for wave, name, sha in PROJECTS:
        path = project(base, wave, name)
        subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked",
                        "--target", "x86_64-unknown-linux-gnu", "--manifest-path", path / "Cargo.toml",
                        "--target-dir", out], env=dict(os.environ, RUSTFLAGS="-C save-temps"), check=True)
    return out / "x86_64-unknown-linux-gnu/release/deps"


def generate(base, directory, image):
    require(digest(image) == TARGET, "node #115 target")
    prior = runpy.run_path(str(base / "RE-001-node115-l1map-pairs/rebuild.py"))
    frames = {r["start"]: r for r in prior["PREV"]["fde_extents"](image)[1] if r["section"] == ".text"}
    seeds = {r["start"]: r for r in json.loads((HERE / "windows.json").read_bytes())}
    links = prior["PREV"]["relative_relocations"](image)
    selected = sorted(seeds)

    def at(v, size):
        i = bisect_right(selected, v+size-1)
        if i:
            start = selected[i-1]
            require(start+seeds[start]["length"] <= v, "measured interval in placement")
        return prior["read_va"](image, v, size)

    def unit(root, pattern):
        path, = root.glob(pattern)
        return prior["NAME"]["Object"](path.read_bytes())

    units = {
        "bin00": unit(directory, "hl_node115_w20_sja_bin-*.hl_node115_w20_sja_bin.*-cgu.00.rcgu.o"),
        "bin11": unit(directory, "hl_node115_w20_sja_bin-*.hl_node115_w20_sja_bin.*-cgu.11.rcgu.o"),
        "lib00": unit(directory, "hl_node115_w20_sja_bin-*.hl_node115_w20_sja_lib-*.hl_node115_w20_sja_lib.*-cgu.00.rcgu.o.rcgu.o"),
        "lib08": unit(directory, "hl_node115_w20_sja_bin-*.hl_node115_w20_sja_lib-*.hl_node115_w20_sja_lib.*-cgu.08.rcgu.o.rcgu.o"),
    }

    def method(obj, i, name):
        s, = [s for s in obj.syms if s[1] == 2 and s[2] == i and s[0] == name]
        return s

    evidence = []

    decoded = {}

    def decode(v):
        if v not in decoded:
            b = at(v, frames[v]["end"]-v)
            evidence.append(dict(start=v, length=len(b), credited=False, sha256=digest(b)))
            decoded[v] = {i.address-v: i for i in prior["MD"].disasm(b, v)}
        return decoded[v]

    def unwind(start, obj, func):
        report = prior["profile"](image, frames[start], obj, func, links)
        fde = bytearray.fromhex(report["source_fde"])
        cie = bytearray.fromhex(report["source_cie"])
        f, c = (int(report[x], 16) for x in ("fde_va", "cie_va"))
        struct.pack_into("<Ii", fde, 4, f+4-c, start-f-8)
        if report["lsda"]:
            slot, = [q for q, target in links.items() if target == 0x5cad7b0]
            require(slot == report["personality_slot"], "unique personality slot")
            struct.pack_into("<i", cie, 19, slot-c-19)
            struct.pack_into("<i", fde, 17, int(report["lsda"], 16)-f-17)
        require(cie.hex() == report["target_cie"] and fde.hex() == report["target_fde"],
                "linked unwind bytes "+hex(start))
        return report

    def rip(op):
        require("rip" in op.op_str and op.disp_offset+4 == op.size and
                struct.unpack("<i", op.bytes[-4:])[0] == op.disp, "RIP-relative instruction")
        return op.address+op.size+op.disp

    linked_proofs = {}

    def artifact(folder, file, sha):
        blob = (base / folder / file).read_bytes()
        require(digest(blob) == sha, "prior "+folder)
        linked_proofs[folder+'/'+file] = dict(file=file, sha256=sha)
        return blob

    prior_rows = defaultdict(list)
    for suffix, wsha, bsha in (
            ("a", "0482c6670754d1b89682e7799ea31470248007445e75c71771612a73d467a740",
             "9936c861aff993bf39954d32aed1bc117733de3535cc8cf446b6915e3684424e"),
    ):
        prefix = f"RE-005-node115-wave20-serde-json-{suffix}-census"
        table = json.loads(artifact(prefix, "windows.json", wsha))
        inputs = artifact(prefix, "bodies.bin", bsha)
        for i, row in enumerate(table["windows"]):
            v = row["start"]
            if v not in seeds:
                continue
            seed = seeds[v]
            idx = seed["section"]
            reader = units[seed["unit"]]
            detail = table["records"][i]
            require(seed["source_symbol"].split(".llvm.")[0] == detail["symbol"] and detail["start"] == v,
                    "Wave 20 symbol with compiler suffix removed")
            start = row["source"]["offset"]
            func = method(reader, idx, seed["source_symbol"])
            original = reader.symbol_bytes(func)
            require(row["end"] == v+len(original) and inputs[start:start+len(original)] == original and
                    digest(original) == row["source"]["body_sha256"], "prior "+prefix)
            fields = table
            for key in row["relocations"]["pointer"]:
                fields = fields[key]
            require(fields == [dict(offset=p, width=4, kind=k, addend=a) for p, k, a, n in
                               relocations(reader, func)], "prior relocation geometry")
            prior_rows[v].append(dict(id=row["id"], source_offset=start, fields=fields))
    require(sum(map(len, prior_rows.values())) == 26 and all(prior_rows[v][0]["id"] == seed["id"]
            for v, seed in seeds.items()), "Wave 20 source records and canonical IDs")
    anchors = {}
    checked = {}
    for prefix, code_sha, record_sha in (
            ("json-container-lookahead", "d2a5d679294f00f4748a92ac309ccdc90f904149a92c8924af7c2899b19b4a0c",
             "0d8f266ba029c76226f4b3bd1187ebf9ca10766ceaa65084ad68715caffafb1a"),
            ("json-reader-error-copies", "238568713a184dc0d44a33bad72ee2466f62146f0f70ddcec6e8a87729255689",
             "f20d020d4878ae314a0aaf7e9dfaa98a583e2c130c9cf98b62cbd2a4d80902e2")):
        folder = f"RE-002-node115-{prefix}-link"
        code = artifact(folder, "linked-code.bin", code_sha)
        records = json.loads(artifact(folder, "linked-comparison.json", record_sha))["records"]
        for r in records:
            t, n, off = r["start"], r["length"], r["offset"]
            if t not in (0x1dbe700, 0x1d75420, 0x1d77b20):
                continue
            require(frames[t]["end"] == t+n and at(t, n) == code[off:off+n], "earlier visitor helper")
            checked[t] = r
    for look in (0x1dbe700,):
        ops = decode(look)
        peek = ops[103].operands[0].imm
        source = rip(ops[290])
        panic = rip(ops[297])
        require(ops[103].mnemonic == "call" and checked[peek]["length"] == 102 and
                [peek, source, panic] == checked[look]["bindings"], "lookahead bindings")
        length, line, column = struct.unpack("<QII", at(source+8, 16))
        require((line, column) == (570, 9) and at(links[source], length).endswith(b"/serde_json/src/read.rs"),
                "checked reader location")
        anchors[look] = dict(peek=peek, location=source, panic=panic, source_file=links[source],
                             look_id=checked[look]["id"], peek_id=checked[peek]["id"])
        decode(peek)
    panic, = {r["panic"] for r in anchors.values()}
    require(links[panic] in frames, "panic slot")


    # External direct occurrences first, then instruction-boundary checks.
    # Do not read any measured FDE while deriving the candidate sets.
    def offsets(raw, t, opcode, destination):
        pos = 0
        while (pos := raw.find(opcode, pos)) >= 0:
            field = pos+len(opcode)
            if field+4 <= len(raw):
                target = t+field+4+struct.unpack_from("<i", raw, field)[0]
                if target == destination:
                    yield pos
            pos += len(opcode)

    def external(opcodes, raw, t, opcode, destination):
        return [off for off in offsets(raw, t, opcode, destination)
                if opcodes.get(off) == (len(opcode)+4, "call")]

    callers = {}
    for v, seed in seeds.items():
        caller = seed["caller"]
        raw = at(caller, frames[caller]["end"]-caller)
        positions = set(offsets(raw, caller, b"\xe8", v)) | set(offsets(raw, caller, b"\xe9", v))
        refs = [(addr-caller, mn) for addr, size, mn, op in prior["MD"].disasm_lite(raw, caller)
                if addr-caller in positions and size == 5 and mn in ("call", "jmp")]
        require(refs, "external reference "+hex(v))
        callers[v] = dict(start=caller, length=len(raw), sha256=digest(raw), refs=refs)


    def edges(raw, address, destinations):
        for opcode in (b"\xe8", b"\xe9"):
            p = 0
            while (p := raw.find(opcode, p)) >= 0 and p+5 <= len(raw):
                q = address+p+5+struct.unpack_from("<i", raw, p+1)[0]
                if q in destinations:
                    yield p, q
                p += 1

    def checked_edges(raw, address, destinations):
        possible = dict(edges(raw, address, destinations))
        if not possible:
            return []
        return [(a-address, possible[a-address]) for a, n, mnemonic, op in prior["MD"].disasm_lite(raw, address)
                if n == 5 and mnemonic in ("call", "jmp") and a-address in possible]

    external = json.loads(artifact("RE-002-node115-thinlto-external-slots-link", "bindings.json",
                                   "a06bacc4b8558da113cd5064008d689a829fc734f54fb8b80cf37119d49ebb2c"))
    externals = {(k, name): value for k, name, value in external["bindings"]}

    helpers = {}
    growth = []
    for name, hcode, hreport, starts in (
            ("json-number-visitors", "75eac1202b69426ea1fe97ebd7e55c63d691fc2c9e5bb7e148385807224647ef",
             "d724559622f56e4f59b0f99f1bba7dad26c029e58d4f4a1b67d7fad883c82ffb", (0x1d772e0, 0x1d77620)),
            ("json-invalid-peek", "9db2a0fec3f253be45862fe6f4ed0b95d2788edb625a5902ff238f3a079bc409",
             "a02d532be15d55d83eab192a6b4683b36a8614c7d74c579489d254a903a88eee", (0x1d76fd0,)),
            ("json-parser-terminators", "76b2e5e871e6d2241ef55b0eb92694902345336e640360678b7a2068f0037958",
             "9da573a57c8cba208da423b25853b32f82dc83dad7c95d4f35dc85cda3dd57f7", (0x1d77cf0,)),
            ("wave20-alloc-panic", "b99d5cad8a9f4859c3e8b3c07df03d484e8cef3c022af736c636248008f569cc",
             "47a2937e1c8d05f23352a1ff0e85ae700dc09bcfcd34918abfe7b22fd6c4da7c", (0x1daeb80,)),
            ("json-position-errors", "6fcfdee9cc8b1f1ae9d34717102f22a49ee4e253da8ef59111318866ce554f56",
             "ef75b1097ddcb1921844c77432cca9e1990d64a9c66a5e97b314cd5ca3b286e6", (0x2cf8390,)),
            ("hashbrown-collections-deque", "fe53a412b6bd91086a8fe481bdf94796d4ac6ed83eca84f866555b2e0b65342f",
             "001fb6fd51bd4a537e451343024fb7a60e92c3bb6fe2e51272f639d870e4016d", ())):
        folder = f"RE-002-node115-{name}-link"
        code = artifact(folder, "linked-code.bin", hcode)
        rows = json.loads(artifact(folder, "linked-comparison.json", hreport))["records"]
        for r in rows:
            t, n, off = int(r["id"].rsplit("-", 1)[-1], 16), r["length"], r["offset"]
            if t not in starts:
                if starts or n != 138 or "4grow" not in r["symbol"]:
                    continue
                growth.append(t)
            require(frames[t]["end"] == t+n and at(t, n) == code[off:off+n], "verified helper")
            helpers[t] = r["id"]
            decode(t)
        require(all(t in helpers for t in starts), "known witnesses")

    # Another tuple reader independently pairs two invalid_length calls
    # and two references to the same recursion-depth site.
    t = 0x1de1a00
    ops = decode(t)
    invalid, = {ops[p].operands[0].imm for p in (505, 535)}
    depth, = {rip(ops[p]) for p in (597, 610)}
    require(frames[t]["end"] == t+696 and frames[invalid]["end"] == invalid+82 and
            ops[152].operands[0].imm == peek and ops[325].operands[0].imm == 0x1d77cf0 and
            ops[439].operands[0].imm == 0x1daeb80 and ops[469].operands[0].imm == 0x2cf8390 and
            ops[563].operands[0].imm == 0x1d76fd0 and rip(ops[584]) == source and
            rip(ops[591]) == rip(ops[617]) == panic, "tuple calls")
    decode(invalid)
    require(struct.unpack("<QII", at(depth+8, 16)) == (58, 1750, 17) and
            at(links[depth], 58).endswith(b"/serde_json/src/de.rs"), "depth position")
    anchors["tuple"] = dict(witness=t, depth=depth, invalid=invalid)
    anchors["helpers"] = helpers

    # The expected formatter in each compiler vtable has one literal.
    # Verify all disjoint candidate formatter FDEs against that section.
    fmt_proofs = {}
    tables = defaultdict(set)

    def expected(obj, ref):
        section = obj.section(ref[2])
        require(section == bytes(16)+struct.pack("<QQ", 1, 0), "unit visitor")
        (p, k, a, sy), = obj.rels(ref[2])
        require((p, k, a) == (24, 1, 0) and "Expected$GT$3fmt" in sy[0], "formatter slot")
        unit_name, func = next((u, s) for u in ("bin11", "lib08") for s in units[u].syms
                               if s[0] == sy[0] and s[1] == 2 and s[2])
        compiler = units[unit_name]
        raw = compiler.symbol_bytes(func)
        (p, k, a, literal), = compiler.rels(func[2])
        require((p, k, a, len(raw)) == (14, 2, -4, 25), "formatter literal")
        text = compiler.section(literal[2])
        require(text in (b"a sequence", b"a tuple of size 2"), "compiler expected text")
        pool = text.decode()
        if pool not in fmt_proofs:
            linked = {}
            for slot, destination in sorted(links.items()):
                if destination not in frames or frames[destination]["end"]-destination != 25:
                    continue
                if at(slot-24, 24) != section[:24]:
                    continue
                if destination not in linked:
                    ops = {i.address-destination: i for i in prior["MD"].disasm(at(destination, 25), destination)}
                    linked[destination] = None
                    if 11 in ops and ops[11].mnemonic == "lea" and "rip" in ops[11].op_str:
                        q = rip(ops[11])
                        if 0x430400 <= q <= 0xb9ea40-len(text) and at(q, len(text)) == text:
                            compiled = link(destination, raw, relocations(compiler, func), [q])
                            if compiled == at(destination, 25):
                                linked[destination] = q
                                decode(destination)
                if linked[destination] is not None:
                    tables[pool].add(slot-24)
            fmt_proofs[pool] = dict(unit=unit_name, section=func[2], raw=raw.hex(),
                                    hits={t: q for t, q in linked.items() if q is not None}, symbols=[])
        require(fmt_proofs[pool]["raw"] == raw.hex(), "same expected formatter")
        if sy[0] not in fmt_proofs[pool]["symbols"]:
            fmt_proofs[pool]["symbols"].append(sy[0])
        return pool

    scanned = Counter()
    calls = {0x1daeb80: set(), 0x1dbe700: set(), peek: set()}
    adapters = []
    for t, frame in sorted(frames.items()):
        n = frame["end"]-t
        if not 64 <= n <= 1024 or t in seeds:
            continue
        scanned["frames"] += 1
        if n == 292:
            adapters.append(t)
        raw = at(t, n)
        selected_edges = []
        for p, q in checked_edges(raw, t, calls):
            if ((q == 0x1daeb80 and n <= 192) or (q == 0x1dbe700 and n >= 192) or
                    (q == peek and n >= 400)):
                calls[q].add(t)
                selected_edges.append((p, q))
        if selected_edges:
            evidence.append(dict(start=t, length=n, sha256=digest(raw), credited=False, edges=selected_edges))
    nested = set()
    for t in adapters:
        if t in calls[0x1dbe700]:
            continue
        raw = at(t, 292)
        refs = checked_edges(raw, t, calls[0x1dbe700])
        if refs:
            nested.add(t)
            evidence.append(dict(start=t, length=292, sha256=digest(raw), credited=False, nested=refs))
    scanned.update(short=len(adapters), nested=len(nested))
    pools = dict(cleanup=sorted(calls[0x1daeb80]), visit=sorted(calls[0x1dbe700] | nested),
                 boolean=sorted(calls[peek]), number=[0x1d772e0, 0x1d77620],
                 grow=sorted(p for p, t in links.items() if t in growth))
    fixed = {"10peek_error": peek, "16has_next_element": look, "7end_seq": 0x1d77cf0,
             "14invalid_length": invalid, "17peek_invalid_type": 0x1d76fd0,
             "12fix_position": 0x2cf8390, "error..ErrorCode$GT$": 0x1daeb80}
    methods_by_name = {"error..Error$GT$$GT$": "cleanup", "9visit_seq": "visit",
                       "16deserialize_bool": "boolean", "18deserialize_number": "number", "4grow": "grow"}
    choices = defaultdict(set)
    trials = {}
    for v, seed in seeds.items():
        obj = units[seed["unit"]]
        s = method(obj, seed["section"], seed["source_symbol"])
        raw = obj.symbol_bytes(s)
        fields = relocations(obj, s)
        covered = [i for p, k, a, n in fields for i in range(p, p+4)]
        require(len(set(covered)) == len(covered) and max(covered) < len(raw), "disjoint fields")
        axes = defaultdict(list)
        slots = []
        for i, ((p, k, a, name), (_, _, _, ref)) in enumerate(zip(fields, obj.rels(s[2]), strict=True)):
            require(k in (2, 4, 9) and a == -4, "relative relocations")
            candidates = [pool for marker, pool in methods_by_name.items() if marker in name]
            targets = [q for marker, q in fixed.items() if marker in name]
            if k == 2:
                require(ref[2] and not ref[3], "section reference")
                section = obj.section(ref[2])
                if len(section) == 32:
                    candidates = [expected(obj, ref)]
                else:
                    require(len(section) == 24, "compiler position")
                    line, col = struct.unpack_from("<II", section, 16)
                    target = {(597, 9): source, (1750, 17): depth}[line, col]
                    anchors.setdefault("positions", {})[line] = dict(compiler=[line, col], address=target,
                                                                     target=struct.unpack("<II", at(target+16, 8)))
                    targets = [target]
            if (k, name) in externals:
                targets.append(externals[k, name])
            require(len(candidates)+len(targets) == 1, "single operand rule "+name)
            if candidates:
                axes[candidates[0]].append(i)
            slots.append(None if candidates else targets[0])
        for name, indices in axes.items():
            require(len({fields[i][3] for i in indices}) == 1, "same compiler symbol")
        trials[v] = slots, axes, fields, raw
    pools.update({k: sorted(vs) for k, vs in tables.items()})
    anchors["formatters"] = fmt_proofs

    def histogram(vectors):
        base, = {vs[0] for vs in vectors}
        hist = Counter([base])
        for vs in vectors:
            new = Counter()
            for m, count in hist.items():
                for n, size in Counter(vs).items():
                    new[m+n-base] += count*size
            hist = new
        require(min(hist) >= 0, "nonnegative product")
        return hist

    def unique(vectors):
        hist = histogram(vectors)
        require(hist[0] == 1, "nonunique selection")
        return [vs.index(min(vs)) for vs in vectors], hist

    placements = {}
    for v, (slots, axes, fields, raw) in trials.items():
        target = prior["read_va"](image, v, len(raw))

        def values(combo):
            bindings = slots.copy()
            for axis, q in zip(axes, combo, strict=True):
                for i in axes[axis]:
                    bindings[i] = q
            return bindings

        def score(combo, wanted):
            full = link(v, raw, fields, values(combo))
            return sum(a != b for a, b in zip(full, wanted, strict=True))

        def scores(candidates, wanted):
            first = [vs[0] for vs in candidates]
            return [bytes(score(first[:i]+[q]+first[i+1:], wanted) for q in vs)
                    for i, vs in enumerate(candidates)]

        rows = [pools[k] for k in axes]
        require(all(len(vs) >= 2 for vs in rows), "finite alternatives")
        vectors = scores(rows, target)
        indices, hist = unique(vectors)
        selected_values = [vs[i] for vs, i in zip(rows, indices, strict=True)]
        require(score(selected_values, target) == 0, "whole-body winner")
        small = [[next(x for x in vs if x != q), q] for vs, q in zip(rows, selected_values, strict=True)]
        dup = [small[0]+[small[0][1]]]+small[1:]
        controls = []
        for candidate, wanted, zeros in ((small, target, 1), (small, bytes([target[0]^1])+target[1:], 0),
                                         (dup, target, 2)):
            sample = scores(candidate, wanted)
            full = [score(combo, wanted) for combo in itertools.product(*candidate)]
            adjustment = sample[0][0]*(len(sample)-1)
            require(full == [sum(xs)-adjustment for xs in itertools.product(*sample)] and
                    histogram(sample) == Counter(full) and full.count(0) == zeros, "bounded product")
            try:
                unique(sample)
            except ValueError as error:
                require(zeros != 1 and str(error) == "nonunique selection", "negative selection")
            else:
                require(zeros == 1, "ambiguous control")
            controls.append(dict(candidates=candidate, target_corruption=wanted != target, scores=full, zeros=zeros))
        placements[v] = dict(slots=values(selected_values), axes=axes, indices=indices, differences=hist,
                             scores_hex=[vec.hex() for vec in vectors], controls=controls, caller=callers[v])

    def resolve(v, obj, field, ref):
        idx, = [i for i, r in enumerate(prior_rows[v][0]["fields"]) if r["offset"] == field[0]]
        kind = next(("whole-body selection "+k for k, ix in placements[v]["axes"].items() if idx in ix),
                    "disjoint reader evidence")
        return placements[v]["slots"][idx], kind
    methods, groups, kinds, aliases = {}, [], {}, defaultdict(list)
    for v, seed in seeds.items():
        t = units[seed["unit"]]
        s = method(t, seed["section"], seed["source_symbol"])
        original = t.symbol_bytes(s)
        require(seed["source_symbol"] == s[0] and digest(original) == seed["source"]["body_sha256"] and
                len(original) == seed["length"] == frames[v]["end"]-v, "source and FDE extent")
        fields = relocations(t, s)
        slots = []
        for field, (_, _, _, ref) in zip(fields, t.rels(s[2]), strict=True):
            q, kind = resolve(v, t, field, ref)
            p, k, a, n = field
            slots.append(q)
            choices[k].add(q)
            kinds[v, p] = kind
        methods[v] = t, s, original, fields, slots, link(v, original, fields, slots)
        if s[0] in aliases:
            continue
        for name, o in sorted(units.items()):
            for candidate in o.syms:
                if candidate[1] == 2 and candidate[2] and candidate[4] == len(original) and o.symbol_bytes(candidate) == original:
                    candidate_fields = relocations(o, candidate)
                    require([(p, k, a) for p, k, a, n in candidate_fields] ==
                            [(p, k, a) for p, k, a, n in fields], "alias geometry")
                    aliases[s[0]].append(dict(unit=name, section=candidate[2], symbol=candidate[0],
                                           fields=candidate_fields, same_fields=candidate_fields == fields))
    require(all(aliases.values()) and len(aliases) == 13, "source aliases")
    records = []
    linked, sources = bytearray(), bytearray()
    for v, (t, s, original, fields, slots, code) in sorted(methods.items()):
        target = prior["read_va"](image, v, len(code))
        require(code == target and prior["read_va"](image, v+1, len(code)) != code, "raw body "+hex(v))

        def wrong(data):
            diff = sum(a != b for a, b in zip(data, target))
            require(diff and len(data) == len(target), "negative control")
            return diff

        refs, controls = [], []
        for i, (p, k, a, n) in enumerate(fields):
            changed = slots.copy()
            changed[i] += 8
            controls.append(wrong(link(v, original, fields, changed)))
            alts = sorted(choices[k]-{slots[i]})
            failures = []
            for q in alts:
                changed[i] = q
                failures.append(wrong(link(v, original, fields, changed)))
            groups.append(dict(kind=k, name=n, address=slots[i],
                               sites=[(v, p)]))
            refs.append(dict(method=kinds[v, p], index=len(groups)-1, alternatives=alts,
                             wrong_alias_mismatches=failures))
        for i in range(len(original)):
            changed = bytearray(original)
            changed[i] ^= 1
            try:
                trial = link(v, changed, fields, slots)
            except ValueError as err:
                require(str(err) in ("compiler relocation", "compiler TLS instruction"), "nonzero source operand")
            else:
                require(wrong(trial) == 1, "source corruption")
        row = seeds[v]
        require(row["source"]["offset"] == len(sources), "source interval")
        records.append(dict(id=row["id"], start=v, length=len(code), end=v+len(code), source_symbol=s[0],
                            dependency=row["dependency"], source_sha256=digest(original), sha256=digest(code),
                            offset=len(linked), source_offset=len(sources), fields=fields, bindings=slots,
                            references=refs, before_raw_equal_bytes=sum(a == b for a, b in zip(original, target)),
                            wrong_per_reference=controls, wrong_binding_mismatches=sum(controls),
                            source_corruptions=len(original), section=s[2], source_candidates=len(aliases[s[0]]),
                            unwind=unwind(v, t, s),
                            new=row["new"], start_evidence=dict(
                                method="Wave 20 FDE, external caller and reader helpers",
                                fde_end=frames[v]["end"], alignment_remainder=v % 16)))
        linked.extend(code)
        sources.extend(original)
    proof = dict(compiler_candidates=aliases, prior=linked_proofs, placements=placements,
                 pools=pools, scanned=scanned, anchors=anchors, prior_rows=prior_rows)
    report = dict(target_sha256=TARGET, target="node115", source_sha256=digest(sources),
                  linked_sha256=digest(linked), bytes=len(linked), locks=PROJECTS,
                  raw_equal_before=sum(r["before_raw_equal_bytes"] for r in records), records=records,
                  reference_groups=groups, witnesses=evidence, aliases={},
                  placement_evidence=proof)
    return {"source-code.bin": sources, "linked-code.bin": linked,
            "linked-comparison.json": (json.dumps(report, separators=(",", ":"), sort_keys=True)+"\n").encode()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    paths = parser.add_mutually_exclusive_group()
    paths.add_argument("--objects", type=Path)
    paths.add_argument("--build-dir", type=Path)
    parser.add_argument("--evidence-root", type=Path, default=HERE.parent)
    parser.add_argument("--registry", type=Path)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    base = args.evidence_root.resolve()
    for wave, name, sha in PROJECTS:
        require(digest((project(base, wave, name) / "Cargo.lock").read_bytes()) == sha, "locked project")
    target = base.parents[1] / "artifacts/node/115/hl-node"
    with tempfile.TemporaryDirectory() as tmp, target.open("rb") as fh:
        directory = args.objects or build(base, (args.build_dir or Path(tmp)).resolve())
        with mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ) as image:
            outputs = generate(base, directory.resolve(), image)
    check_registry(args.registry or base.parent / "byte-windows.json",
                   json.loads(outputs["linked-comparison.json"])["records"])
    for name, data in outputs.items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(data)
        else:
            require((HERE / name).read_bytes() == data, name + " differs")
        print(digest(data), name)


if __name__ == "__main__":
    main()
