"""RE-009 #3910. Bind the Rayon checkpoint chain while all nine text windows are hidden."""
from bisect import bisect
from collections import defaultdict
import itertools
import json
import re
import struct
import sys
from io import BytesIO

from elftools.elf.elffile import ELFFile
from capture import HERE, LANES, UNITS, NAMES, sha, only

WORK = HERE.parent
sys.path.insert(0, str(WORK / "RE-009-node115-abci-checkpoint-execution"))
from verify import Target, SHA, operands, compare, require
from elf_index import unwind_index
from unwind_compare_115 import trimmed
import capstone as cs

SCOPE = (0x3d9c4c0, 0x3d9d480, 0x3d9da90, 0x3ebe630, 0x3ebe950, 0x3ec15a0,
         0x43d7470, 0x43d7720, 0x43d79b0)
EXCLUDE = (0x3d4a1f0, 0x3d4a640, 0x3d4acf0, 0x3d4b410, 0x3d4bb90, 0x3d4be10, 0x3d4c090)
SUBJECT = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


class Outside(Target):
    def __init__(self):
        view = bytearray((HERE.parents[2] / "artifacts/node/115/hl-node").read_bytes())
        require(sha(view) == SHA == SUBJECT, "wrong target")
        # The header contains (start, FDE address) pairs, not the FDE contents.
        sections, index = unwind_index(view)
        self.sections = [s for s in sections if s["flags"] & 2]
        self.index = {(r["start"], r["fde"]) for r in index}
        self.address = dict(self.index)
        self.upper = {r["start"]: r["next_index_upper_bound"] for r in index}
        ordered = sorted(self.address.values())
        self.frame_end = {x: y for x, y in zip(ordered, ordered[1:])}
        self.excluded = []
        for va in SCOPE + EXCLUDE:
            ptr = self.address[va]
            self.excluded.extend(((va, self.upper[va]), (ptr, self.frame_end[ptr])))
        for start, end in self.excluded:
            sec = self.section(start)
            require(self.section(end - 1) == sec and sec["name"] in (".text", ".eh_frame"), "excluded span")
            pos = sec["offset"] + start - sec["address"]
            view[pos:pos + end - start] = b"\xcc" * (end - start)
        self.data = bytes(view)
        self.decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
        self.decoder.detail = True
        self.relative = {}
        rela = only(s for s in sections if s["name"] == ".rela.dyn")
        for addr, info, addend in struct.iter_unpack("<QQq", self.read(rela["address"], rela["size"])):
            if info == 8:
                self.relative[addr] = addend

        # The standard whole-section parser would have to consume the withheld FDEs.
        # Read disjoint fixed headers with #115's PC-relative signed four-byte encoding.
        # The full parser is used separately, only after prediction.
        self.fdes = {}
        self.on_disk = defaultdict(list)
        eh = self.section(ordered[0])
        for va, ptr in sorted(self.index):
            if va in SCOPE + EXCLUDE:
                continue
            pos = ptr - eh["address"] + eh["offset"]
            length, delta, start, size = struct.unpack_from("<IIii", self.data, pos)
            require(length >= 12 and ptr + 8 + start == va and size >= 0, "outside header")
            self.fdes[va] = dict(fde=ptr, cie=ptr + 4 - delta, start=va, end=va + size)
            self.on_disk[size].append(va)
        self.evidence = dict(excluded=self.excluded)
        self.unwind = {}
        for lo, hi in self.excluded:
            require(super().read(lo, hi-lo) == b"\xcc" * (hi-lo), "holdout bytes")
            try:
                self.read(lo, 1)
            except ValueError as e:
                require(str(e) == "attempted read of a withheld window", "unexpected rejection")
            else:
                raise ValueError("read guard bypassed")
        print("hidden text and frame spans", len(self.excluded))

    def read(self, addr, size):
        require(all(addr >= end or addr + size <= start for start, end in self.excluded),
                "attempted read of a withheld window")
        return super().read(addr, size)

    def edges(self, addr):
        body = self.body(addr)
        return operands(self.disassemble(addr, body), addr, addr + len(body))

    def got(self, addr):
        return only(k for k, v in self.relative.items() if v == addr and self.section(k)["name"] == ".got")

    def matches(self, role, source, relocs):
        """Use compiler fields for the mask, with the worker's one GOTTPOFF relaxation."""
        hits = []
        for va in self.on_disk[len(source)]:
            target = self.body(va)
            if "worker" in role and not target.startswith(source[:15]):
                continue
            try:
                result = compare(source, target, relocs)
            except ValueError as error:
                if "worker" in role and "Relaxation bytes differ" in str(error):
                    continue
                raise
            if result["relocation_qualified"]:
                hits.append(va)
        require(hits, "no outside match for " + role)
        self.evidence[role] = dict(bytes=len(source), source_sha256=sha(source), matches=hits)
        return hits


def data_symbols(t):
    """Read external operands of the independently compiled 48-byte user-row pair."""
    folder = WORK / "RE-001-node115-parallel-row-scans"
    info = json.loads((folder / "census.json").read_bytes())
    require(info["target_sha256"] == SHA, "parallel-row witness")
    raw = (folder / "bodies.bin").read_bytes()
    roles, by_va, named = {}, {}, defaultdict(list)
    for row in info["records"]:
        va = row["start"]
        if va not in (0x3d9c150, 0x3ebda40):
            continue
        n, pos = row["end"] - va, row["source_offset"]
        code = raw[pos:pos + n]
        fields = t.edges(va)
        require(sha(code) == row["source_body_sha256"] and sha(t.body(va)) == row["target_body_sha256"]
                and compare(code, t.body(va), row["relocations"])["relocation_qualified"], "witness body")
        require(set(fields) == {r["offset"] for r in row["references"]}, "witness operands")
        by_va[hex(va)] = dict(source_sha256=sha(code), target_sha256=sha(t.body(va)))
        for ref in row["references"]:
            ins, dest = fields[ref["offset"]]
            require(dest == ref["destination"], "witness edge")
            if ref["kind"] == "location":
                name = {"library/core/src/iter/traits/accum.rs": "accum",
                        "rayon-1.10.0/src/slice/mod.rs": "slice"}[ref["object"][0]]
            elif ref["kind"] == "data":
                require(ref["value"] == b"mid > len".hex(), "split literal")
                name = "message"
            else:
                choices = [key for key in ("free", "tls", "registry", "reserve", "overflow", "cleanup",
                                            "panic", "memcpy", "resume") if NAMES[key] in ref["symbol"]]
                if not choices:
                    continue
                name = only(choices)
            require(roles.setdefault(name, dest) == dest, "conflicting sibling call")
            named[name].append(ins.address)
            if isinstance(ref.get("target"), int):
                require(t.relative[dest] == ref["target"] and t.got(ref["target"]) == dest, "sibling GOT")
    require(len(by_va) == 2 and len(roles) == 12, "disjoint sibling roles")
    t.evidence["parallel_rows"] = dict(bodies=by_va, sites=dict(named))
    return roles


def dynamic(t, names):
    elf = ELFFile(BytesIO(t.data))
    symbols = elf.get_section_by_name(".dynsym")
    def slot(section, kind, name):
        return only(pos for pos, info, _ in struct.iter_unpack("<QQq", elf.get_section_by_name(section).data())
                    if info & 0xffffffff == kind and symbols.get_symbol(info >> 32).name == name)
    require(slot(".rela.dyn", 6, "memcpy") == names["memcpy"], "memcpy")
    resume, target = slot(".rela.plt", 7, "_Unwind_Resume"), names["resume"]
    plt = t.read(target, 6)
    require(t.section(target)["name"] == ".plt" and plt[:2] == b"\xff\x25" and
            target + 6 + struct.unpack("<i", plt[2:])[0] == resume, "resume PLT")
    native = json.loads((WORK / "RE-009-i3910-checkpoint-placement/witnesses.json").read_bytes())
    for role, sym in (("free", "_rjem_sdallocx"), ("cleanup", "_RNvNtCsgEmfK2I1SDS_4core9panicking16panic_in_cleanup")):
        entry = t.relative[names[role]]
        require(int(native[sym]["start"], 16) == entry and sha(t.body(entry)) == native[sym]["sha256"],
                "disjoint runtime symbol")
    t.evidence["imports"] = dict(resume_slot=resume, memcpy_slot=names["memcpy"])


def helpers(t, compiler):
    names = data_symbols(t)
    dynamic(t, names)
    for name, helper in compiler["helpers"].items():
        body = bytes.fromhex(helper["raw"])
        require(sha(body) == helper["sha256"], name + " digest")
        found = t.matches(name, body, helper["fields"])
        if name == "reserve":
            require(names[name] in found, "reserve copy")
        else:
            names[name] = only(found)
        dest = names[name]
        require(set(t.edges(dest)) == {r["offset"] for r in helper["fields"]}, "helper operand boundary")
        print(name, hex(dest), "body", len(body), "candidates", len(found))
    grow = names["grow"]
    finish = t.edges(grow)[0x35][1]
    same = [va for va in t.evidence["reserve"]["matches"] if t.edges(va)[0x60][1] == finish]
    require(same == [names["reserve"]], "unique shared finish_grow")
    t.evidence["reserve"]["finish_grow"] = finish
    names["grow"] = t.got(grow)
    require(t.edges(names["list_complete"])[0xe1][1] == names["list_drop"], "list completion cleanup")
    require(only(t.edges(names["list_drop"]).values())[1] == names["free"], "list cleanup free")
    constants = {}
    for lane in LANES:
        for row in compiler["rows"][lane].values():
            for ref in row["fields"]:
                if "data" not in ref:
                    continue
                data, va = ref["data"], names[ref["role"]]
                blob = bytes.fromhex(data["raw"])
                require(blob == t.read(va, len(blob)), "constant bytes")
                constants[ref["role"]] = dict(address=va, sha256=sha(blob), length=len(blob))
                if "path" in data:
                    back = t.relative[va]
                    constants[ref["role"]].update(path_address=back, path=data["path"])
                    require(t.read(back, len(data["path"])) == data["path"].encode(), "file name")
    t.evidence["constants"] = constants
    return names


def raw_prototype(packet, symbol, size):
    """Only unplaced compiler records. Ignore previous placement assignments and call lists."""
    p = WORK / packet
    doc = json.loads((p / "census.json").read_bytes())
    require(doc["target_sha256"] == SHA, "prototype target")
    raw = (p / "bodies.bin").read_bytes()
    variants = {}
    for row in doc["records"]:
        if row["end"] - row["start"] == size and symbol in row.get("source_symbol", row.get("symbol", "")):
            code = raw[row["source_offset"]:row["source_offset"] + size]
            require(sha(code) == row["source_body_sha256"], "prototype checksum")
            variants[code] = row["relocations"]
    return only(variants.items())


def workers(t, bridges, names):
    workers = t.matches("worker", *raw_prototype("RE-002-i3929-tokio-rayon-vtable-census", "9in_worker", 215))
    joins = t.matches("join", *raw_prototype("RE-002-node115-rayon-bridge-jobs", "12join_context", 1273))
    rows = {}
    for worker in workers:
        edges = t.edges(worker)
        join = edges[0x53][1]
        if join not in joins:
            continue
        refs = t.edges(join)
        bridge = refs[0x1ea][1]
        if bridge not in bridges.values():
            continue
        require(edges[0x29][1] == names["registry"] and
                refs[0x4c6][1] == refs[0x4e7][1] == names["list_drop"], "worker/runtime connection")
        job, second = refs[0xff][1], refs[0x3ba][1]
        require(t.edges(job)[0x8e][1] == t.edges(second)[0x78][1] == bridge, "job callbacks")
        require(bridge not in rows, "worker ambiguity")
        rows[bridge] = dict(worker=worker, join=join, bridge=bridge, job=job, right=second)
    require(set(bridges.values()) == set(rows), "worker coverage")
    t.evidence["callbacks"] = {k: rows[v] for k, v in bridges.items()}
    return {k: rows[v]["worker"] for k, v in bridges.items()}


def metadata(t, compiler):
    """Use the surviving LSDA order, neighboring records and the header index."""
    sec = only(s for s in t.sections if s["name"] == ".gcc_except_table")
    data = t.read(sec["address"], sec["size"])
    cie = t.fdes[0x3d9c150]["cie"]
    length, = struct.unpack("<I", t.read(cie, 4))
    shared = bytearray(t.read(cie, length + 4))
    slot = cie + 19 + struct.unpack_from("<i", shared, 19)[0]
    shared[19:23] = bytes(4)
    native = json.loads((WORK / "RE-009-i3910-checkpoint-placement/witnesses.json").read_bytes())
    witness = native["rust_eh_personality"]
    require(int(witness["start"], 16) == t.relative[slot] and
            sha(t.body(t.relative[slot])) == witness["sha256"], "personality")
    t.evidence["personality"] = dict(cie=cie, slot=slot, target=t.relative[slot])
    others = sorted(r["fde"] for r in t.fdes.values() if r["cie"] == cie)

    def location(p):
        size, offset = struct.unpack("<Bi", t.read(p+16, 5))
        require(size == 4 and offset, "neighbor LSDA")
        return p+17+offset

    outside = [location(ptr) for ptr in others]
    require(all(a < b for a, b in zip(outside, outside[1:])), "outside LSDA inversion")
    t.evidence["lsda_order"] = dict(outside_frames=len(others), strict_increases=len(others)-1,
                                    first=outside[0], last=outside[-1])
    print("strictly ordered disjoint same-CIE LSDA addresses", len(outside))
    entries, padding = {}, {}
    for lane in LANES:
        for role, row in compiler["rows"][lane].items():
            src, obj = bytes.fromhex(row["raw"]), row["frame"]
            require(len(src) == obj["range"] and sha(src) == row["sha256"], "complete source")
            require(obj["cie"] == shared.hex() and obj["personality"] == "rust_eh_personality", "CIE")
            lsda = bytes.fromhex(row["lsda_section"])
            matches = [sec["address"] + m.start() for m in re.finditer(re.escape(lsda), data)]
            require(len(matches) == (3 if role == "extend" else 1), "LSDA occurrence count")
            full = bytes.fromhex(obj["cfa"])
            cfa = trimmed(full)
            padding[lane + "_" + role] = len(full) - len(cfa)
            obj = dict(obj, cfa=cfa.hex())
            for pos in matches:
                entry = (role, None if role == "extend" else lane, obj, lsda)
                require(entries.setdefault(pos, entry) == entry, "LSDA alias")
    require(len(entries) == len(SCOPE) and not set(entries).intersection(outside), "LSDA cardinality")
    dispatch, bridges, consumers = [], {}, {}
    evidence = {}
    for va, pos in zip(sorted(SCOPE, key=t.address.get), sorted(entries)):
        ptr = t.address[va]
        role, lane, obj, lsda = entries[pos]
        k = bisect(others, ptr)
        lower, upper = others[k-1:k+1]
        bracket = outside[k-1:k+1]
        require(bracket[0] < pos < bracket[1] and 0 <= t.upper[va] - va - obj["range"] < 16,
                "outside LSDA order or text alignment")
        cfa = bytes.fromhex(obj["cfa"])
        require(cfa.startswith(b"\x04" + bytes(4)), "LSDA field")
        fde = bytearray(struct.pack("<IIiI", 12 + len(cfa), ptr+4-cie, va-ptr-8, obj["range"])) + cfa
        struct.pack_into("<i", fde, 17, pos-ptr-17)
        require(len(fde) == t.frame_end[ptr] - ptr, "FDE length")
        t.unwind[va] = bytes(fde)
        evidence[hex(va)] = dict(fde=ptr, cie=cie, lsda=pos, lsda_section=lsda.hex(),
                                 nearby_fdes=[lower, upper], lsda_bracket=bracket)
        print(hex(va), role, lane or "shared", "FDE", hex(ptr), len(fde), "LSDA", hex(pos), len(lsda))
        if role == "extend":
            dispatch.append(va)
        else:
            (bridges if role == "bridge" else consumers)[lane] = va
    require(set(dispatch) == set(SCOPE[:3]) and set(bridges) == set(consumers) == set(LANES), "role coverage")
    t.evidence["compiler_trailing_cfa_nop_bytes_removed"] = padding
    t.evidence["metadata"] = evidence
    return dispatch, bridges, consumers


def inbound(t, dispatchers):
    """The sweep sees traps instead of any of the nine subjects or seven scanner/fold bodies."""
    sec = t.section(dispatchers[0])
    code = t.data[sec["offset"]:sec["offset"] + sec["size"]]
    hits = []
    for match in re.finditer(rb"(?=([\xe8\xe9]|\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]))", code):
        if match.end(1) + 4 <= len(code):
            dest = sec["address"] + match.end(1) + 4 + struct.unpack_from("<i", code, match.end(1))[0]
            if dest in dispatchers:
                hits.append((sec["address"] + match.start(), dest))
    require(not hits and not set(dispatchers).intersection(t.relative.values()), "outside dispatcher witness")
    elf = ELFFile(BytesIO(t.data))
    require(elf.get_section_by_name(".symtab") is None and
            not any(s["st_value"] in dispatchers for s in elf.get_section_by_name(".dynsym").iter_symbols()),
            "external symbols")
    print("no outside E8/E9, RIP LEA, dynamic symbol or RELATIVE addend to a dispatcher")


def encode(row, va, bindings):
    output = bytearray.fromhex(row["raw"])
    fields = []
    pending = []
    for ref in row["fields"]:
        k, o = ref["role"], ref["offset"]
        require(output[o:o+4] == bytes(4) and ref["width"] == 4 and ref["addend"] == -4, "field extent")
        require(ref["kind"] == (2 if k in ("accum", "slice", "message") else 9 if
                k in ("registry", "panic", "overflow", "cleanup", "memcpy", "grow", "free") else 4),
                "relocation type")
        if k == "bridge" and k not in bindings:
            pending.append({name: ref[name] for name in ("offset", "width", "kind", "addend")})
            continue
        dest = bindings[k]
        struct.pack_into("<i", output, o, dest + ref["addend"] - va - o)
        fields.append(dict(role=k, offset=o, kind=ref["kind"], destination=dest,
                           bytes=output[o:o+4].hex()))
    return dict(body=bytes(output), fields=fields, relocations=pending)


def predict(t, compiler):
    dispatch, bridges, consumers = metadata(t, compiler)
    inbound(t, dispatch)
    bindings = helpers(t, compiler)
    registry = workers(t, bridges, bindings)
    print("disjoint runtime", {k: hex(v) for k, v in bindings.items()})
    print("worker closure bridge", t.evidence["callbacks"])
    print("worker candidates", len(t.evidence["worker"]["matches"]),
          "join candidates", len(t.evidence["join"]["matches"]))
    t.evidence["bindings"] = bindings
    rows = compiler["rows"]
    results = {}
    for lane in LANES:
        for key, va in (("bridge", bridges[lane]), ("consume", consumers[lane])):
            names = bindings | {"encoder": bindings[lane], "worker": registry[lane], "consume": consumers[lane]}
            results[va] = dict(lane=lane, role=key, **encode(rows[lane][key], va, names))
    for va in dispatch:
        choices = [encode(rows[lane]["extend"], va, bindings) for lane in LANES]
        require(choices[0] == choices[1] == choices[2], "non-shared dispatcher fields")
        results[va] = dict(lane=None, role="extend", **choices[0])
    alternatives = {}
    for order in itertools.permutations(LANES):
        variants = {va: encode(rows[lane]["extend"], va, bindings | {"bridge": bridges[lane]})["body"]
                    for va, lane in zip(dispatch, order)}
        alternatives[order] = variants
    require(len({sha(b"".join(rows.values())) for rows in alternatives.values()}) == 6, "six assignments")
    return results, alternatives
