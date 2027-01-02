#!/usr/bin/env python3
"""Place all 59 save/reopen operands with the four measured .text extents erased."""
import argparse
import collections
import json
from pathlib import Path
import struct
import sys

import capstone as cs

from extract import check, frame_digest, sha, uc
from elf_index import sections

HERE = Path(__file__).resolve().parent
WAVE = Path("research/work-items/RE-009-i3910-storage-relocations-wave4")
NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SIDE, OPEN, WRITE, ERROR = 0x38c2580, 0x3915d30, 0x422f030, 0x422f740
WIDTHS = {SIDE: 271, OPEN: 751, WRITE: 740, ERROR: 185}
OWNERS = {SIDE: "evm", OPEN: "evm", WRITE: "evm", ERROR: "foundation"}
# Pass one receives compiler bodies and RELA metadata. No historical destination or
# measured bytes go to placement. The prior placement is compared only in pass two.
PINS = {
    WAVE / "inputs.json": "6411fdcfa3a1e0892e3c4fe821a032c7310d1f2887d47844ef772a7da0186759",
    HERE / "compiler.json": "72279eec672c9b8a259f98003abe0edd0143e9677c13bf19513b5807d40ec7d3",
    Path("tools/unwind_compare_115.py"): "3a15a9ddb3065cd96e8b01392ad2c00b6390b2575d788ecac8a098e21c4d06ba",
    Path("tools/elf_index.py"): "41b74445445eb2ad4fda5f7699042ac06dae9cfa1a6262ef96b15fda7d8c4777",
    Path("tools/fde_extents.py"): "26cf8a1f90cab39a6d309a53acdd31a275736ce0e860af8064175e2f647e5b73",
}


def read_json(path):
    return json.loads(path.read_bytes())


def one(values):
    value, = values
    return value


def source_inputs():
    for path, expected in PINS.items():
        check(sha(path.read_bytes()) == expected, str(path))
    upstream = read_json(WAVE / "inputs.json")
    objects = {}
    for r in upstream["targets"]:
        a = r["start"]
        if a not in WIDTHS:
            continue
        n, k = WIDTHS[a], r["source_offset"]
        check(r["source_encoding"] == "hex" and n == r["size"], "Rust source extent")
        raw = bytes.fromhex(Path(r["source_path"]).read_text())[k:k+n]
        check(sha(raw) == r["source_body_sha256"], "compiler digest")
        # Only use the emitted relocation descriptors and symbol strings, in object order.
        meta = one(t for t in read_json(Path(r["relocations_path"]))["records"]
                   if t["start"] == a and t["end"] == a+n)
        names = [t["symbol"] for t in meta["references"]]
        fields = {}
        for rel, name in zip(meta["relocations"], names, strict=True):
            pos = rel["offset"]
            check(rel["width"] == 4 and rel["kind"] in (2, 4, 9) and rel["addend"] == -4
                  and pos not in fields and raw[pos:pos+4] == bytes(4), "nonempty RELA")
            fields[pos] = dict(rel, symbol=name)
        objects[a] = (r["id"], raw, fields)
    check(objects.keys() == WIDTHS.keys(), "missing object")
    runtime = {r["symbol"]: (r["witness_start"], r["witness_id"])
               for r in upstream["witnesses"] if r["witness_component"] == "foundation"}
    return objects, runtime


def sanitized(data):
    sec = one(s for s in sections(data) if s["name"] == ".text")
    buf = bytearray(data)
    for a, n in WIDTHS.items():
        off = a - sec["address"] + sec["offset"]
        buf[off:off+n] = bytes(n)
    return uc.Image(bytes(buf), uc.TARGET_NAMES)


class Witness:
    def __init__(self, image):
        self.im = image
        self.md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
        self.md.detail = True
        self.compiler = read_json(HERE / "compiler.json")
        self.peers, self.evidence, self.edges, self.literals = {}, {}, {}, {}
        self.patch = {}
        self.locals = collections.defaultdict(list)
        for a, f in image.fdes.items():
            self.locals[f["end"]-a].append(a)
        for a, n in WIDTHS.items():
            check(image.fdes[a]["end"] == a+n and image.body(a, n) == bytes(n), "unhidden target")
        names = [s for s, _, _ in image._symtab(".dynsym", ".dynstr")]
        self.relative, self.imports = {}, {}
        for slot, info, dest in struct.iter_unpack("<QQq", self.whole(".rela.dyn")):
            if info == 8:
                self.relative[slot] = dest
            elif info & 0xffffffff == 6 and dest == 0:
                self.imports[names[info >> 32]] = slot
        jumps = {s: names[i >> 32] for s, i, _ in struct.iter_unpack("<QQq", self.whole(".rela.plt"))
                 if i & 0xffffffff == 7}
        plt, self.stubs = self.whole(".plt"), {}
        for k in range(0, len(plt), 16):
            if plt[k:k+2] == b"\xff\x25":
                address = image.secs[".plt"]["address"] + k
                self.stubs[jumps[address + 6 + struct.unpack_from("<i", plt, k+2)[0]]] = address

    def whole(self, section):
        check(section != ".text", "text region")
        s = self.im.secs[section]
        return self.im.data[s["offset"]:s["offset"]+s["size"]]

    def body(self, address):
        n = self.im.fdes[address]["end"] - address
        check(all(address+n <= a or address >= a+size for a, size in WIDTHS.items()),
              "overlapping code witness")
        return self.im.body(address, n)

    def got(self, function):
        s = self.im.secs[".got"]
        return one(k for k, v in self.relative.items()
                   if v == function and s["address"] <= k < s["address"]+s["size"])

    def read(self, address, n, section=".rodata"):
        check(section in (".rodata", ".data.rel.ro"), "data section")
        sec = self.im.secs[section]
        k = self.im._offset(section, address)
        check(k+n <= sec["offset"]+sec["size"], "out of bounds")
        return self.im.data[k:k+n]

    def locations(self, path):
        data = self.whole(".rodata")
        check(data.count(path) == 1, "filename ambiguity")
        base = self.im.secs[".rodata"]["address"] + data.index(path)
        entries = []
        for address, target in self.relative.items():
            if base == target:
                n, line, col = struct.unpack("<QII", self.read(address+8, 16, ".data.rel.ro"))
                if n == len(path) and line and col:
                    entries.append((address, line, col))
        self.literals[path.decode()] = [[hex(k), line, col] for k, line, col in sorted(entries)]
        return sorted(entries)

    def edge(self, address, offset):
        pair = (address, offset)
        if pair not in self.edges:
            if address not in self.evidence:
                body = self.body(address)
                code = list(self.md.disasm(body, address))
                check(sum(i.size for i in code) == len(body), "incomplete instruction stream")
                self.evidence[address] = (sha(body), code)
            _, code = self.evidence[address]
            pc = address + offset
            i = one(i for i in code if i.address <= pc < i.address+i.size)
            check(i.address+i.size == pc+4, "not a terminal operand")
            if i.disp_size == 4 and i.address+i.disp_offset == pc:
                check(any(o.type == cs.CS_OP_MEM and o.mem.base == cs.x86.X86_REG_RIP
                          for o in i.operands), "RIP anchor")
            else:
                check(i.imm_size == 4 and i.address+i.imm_offset == pc and i.mnemonic in ("jmp", "call"),
                      "not a branch")
            dest = pc + 4 + struct.unpack("<i", i.bytes[-4:])[0]
            self.edges[pair] = dict(pc=hex(i.address), offset=offset, op=i.mnemonic,
                                    bytes=i.bytes.hex(), destination=hex(dest))
        return self.patch.get(pair, int(self.edges[pair]["destination"], 0))

    def candidates(self, name):
        if name not in self.peers:
            r = self.compiler[name]
            matches = []
            for a in self.locals[r["size"]]:
                if a in WIDTHS:
                    continue
                b = bytearray(self.body(a))
                for k, *_ in r["fields"]:
                    b[k:k+4] = bytes(4)
                if sha(b) == r["sha256"]:
                    matches.append(a)
            self.peers[name] = sorted(matches)
        return self.peers[name]

    def literal(self, role, offset, va):
        slot = one(r for r in self.compiler[role]["fields"] if r[0] == offset)
        data = bytes.fromhex(slot[3])
        check(self.read(va, len(data)) == data, "compiler literal")
        self.literals[hex(va)] = data.hex()
        return va

    def report(self):
        return dict(matches={k: list(map(hex, v)) for k, v in self.peers.items()},
                    edges={hex(a): dict(sha256=d, references=[self.edges[p] for p in sorted(self.edges)
                                                           if p[0] == a])
                           for a, (d, _) in self.evidence.items()}, literals=self.literals)


def predict(w, objects, runtime):
    """Return inferred fields and their constraints. The view has no held-out code."""
    selected, old = {}, {}
    def add(a, k, target, role, reason, *, prior=False):
        f = objects[a][2][k]
        check((a, k) not in selected and role in f["symbol"], f"compiler role {a:#x}/{k}")
        selected[a, k] = dict(f, predicted_va=target, basis=reason, wave4=prior)
        if prior:
            old[a, k] = target

    # Rebuild even the retained Wave 4 operands from import and foundation records.
    for a, (_, raw, fields) in objects.items():
        for k, f in fields.items():
            s = f["symbol"]
            if s in runtime:
                body, wid = runtime[s]
                check(f["kind"] == 9 and w.body(body), "foundation extent")
                add(a, k, w.got(body), s, f"{wid} GOT -> {body:#x}", prior=True)
            elif s == "memcpy":
                check(f["kind"] == 9, "memcpy GOT")
                add(a, k, w.imports[s], s, "GLOB_DAT", prior=True)
            elif s == "_Unwind_Resume":
                check(f["kind"] == 4, "resume PLT")
                add(a, k, w.stubs[s], s, "JUMP_SLOT and PLT stub", prior=True)
    check(len(old) == 28, "unexpected Wave 4 set")
    for a, name in [(WRITE, "hashes"), (ERROR, "pack_error")]:
        r = w.compiler[name]
        check(sha(objects[a][1]) == r["sha256"] and
              [(k, x["kind"]) for k, x in objects[a][2].items()] ==
              [(k, t) for k, t, *_ in r["fields"]], "new compiler differs")
    check(one(f[2] for f in w.compiler["pack_error"]["fields"] if f[0] == 167) == "drop_pack",
          "pack cleanup symbol")
    e = w.edge
    fde = w.im.fdes

    def peer(name, addr):
        check(addr in w.candidates(name), f"wrong {name} body")
        check(frame_digest(w.im.frame(addr)) == w.compiler[name]["unwind_sha256"],
              f"unwind mismatch {addr:#x}")
        return addr

    # The unique height-writer template and its two cold arms anchor this group.
    height = peer("height", one(w.candidates("height")))
    diag = peer("json_error", e(height, 743))
    pack_error = e(height, 642)
    check(pack_error == ERROR, "messagepack error entry")
    sibling = one(a for a in w.candidates("hashes")
                  if e(a, 603) == diag and e(a, 667) == pack_error)
    same = [(235, 251, "Lanon"), (245, 261, "eq_ignore_ascii_case"),
            (499, 498, "ensure_dirs"), (525, 532, "write_file"),
            (603, 743, "closure"), (667, 642, "closure")]
    for k, other, symbol in same:
        check(e(sibling, k) == e(height, other), "two different writer siblings")
        add(WRITE, k, e(sibling, k), symbol, f"{sibling:#x}+{k} and {height:#x}+{other}")
    check(w.relative[e(sibling, 499)] == 0x15020f0 and
          w.relative[e(sibling, 525)] == 0x15024a0, "publication helpers")
    w.literal("hashes", 235, e(sibling, 235))
    indent = w.literal("hashes", 416, e(sibling, 416))
    check(len({e(a, 416) for a in w.candidates("hashes")}) == 3, "indent literal copies")
    add(WRITE, 416, indent, "Lanon", f"{sibling:#x}+416 shares the two cold calls")
    # Distinguish specializations by their own object code and all three keys.
    for k, name, labels in [(323, "pack", (127, 196, 256)), (457, "json", (88, 192, 300))]:
        addr = peer(name, one(w.candidates(name)))
        check(one(f[2] for f in w.compiler["hashes"]["fields"] if f[0] == k) == name,
              "serializer symbol")
        for pos in labels:
            w.literal(name, pos, e(addr, pos))
        check(addr != e(sibling, k), "using unrelated serializer")
        add(WRITE, k, addr, "LtHashes", f"unique {name} compiler body and three keys")

    # Distinguish the save diagnostic from the reader with the same non-RELA bytes.
    for k, other, symbol in [(18, 19, "Display"), (47, 51, "Lanon"),
                             (57, 61, "format_err"), (123, 114, "io..error..Error")]:
        add(ERROR, k, e(diag, other), symbol, f"shared object symbol with {diag:#x}+{other}")
    peer("format", e(diag, 19))
    peer("report", e(diag, 61))
    w.literal("pack_error", 47, e(diag, 51))
    versions = w.candidates("pack_error")
    check(len(versions) == 3 and all(e(a, 47) == e(diag, 51) for a in versions), "diagnostic group")
    got = one({e(a, 35) for a in versions})
    display = w.relative[got]
    check(w.got(display) == got, "display slot")
    for pos, text in [(89, b"\x15invalid value write: "), (178, b"!serialize data model is invalid: "),
                      (212, b"depth limit exceeded"),
                      (241, b"attempt to serialize struct, sequence or map with unknown length")]:
        check(w.read(e(display, pos), len(text)) == text, "wrong rmp error formatter")
    add(ERROR, 35, got, "rmp_serde..encode..Error", "three other pack errors and four Display arms")
    drops = w.candidates("drop_pack")
    local = peer("drop_pack", one(a for a in drops if e(a, 49) == e(diag, 114)))
    check(e(0x421bb70, 1225) == local == w.relative[e(0x421bb70, 1146)], "other drop and vtable")
    check(w.candidates("io_drop") and e(diag, 114) not in w.candidates("io_drop"),
          "preserve I/O implementation disagreement")
    add(ERROR, 167, local, "drop_in_place", "same I/O child and disjoint action unwind/vtable")

    # Both observed callers lead to the held-out sidecar. The load direction
    # supplies the same formatter reference, format literal and a source boundary.
    load, save = 0x38c2690, 0x38c2e00
    check(e(load, 670) == e(save, 915) == SIDE, "sidecar callers")
    fmt = peer("format", e(load, 124))
    check(fmt == e(0x44681e0, 314), "second use of directory formatter")
    suffix = e(load, 139)
    check(w.read(suffix, 18) == b"\xc0\x0f/lt_hashes.json\0" and
          w.whole(".rodata").count(b"lt_hashes.json") == 1, "sidecar template")
    location, _, _ = one(w.locations(b"l1/src/evm/hash.rs"))
    check(location + 24 == e(load, 173), "sidecar source order")
    add(SIDE, 53, fmt, "Display", f"load {load:#x}+124 and restore formatter")
    add(SIDE, 65, suffix, "Lanon", f"load {load:#x}+139 with unique suffix")
    add(SIDE, 177, location, "data.rel.ro", "sole EVM hash Location just before load Location")
    # The new writer is the only aligned intervening slot before the height writer.
    writer = (fde[sibling]["end"] + 15) & ~15
    check(writer == WRITE and (fde[writer]["end"]+15) & ~15 == height and
          fde[height]["fde"] - fde[writer]["fde"] == fde[writer]["fde"] - fde[sibling]["fde"],
          "writer ordering")
    add(SIDE, 188, writer, "write", "aligned writer between same-diagnostic sibling and height")

    # Separate pruning and reopening paths supply the vector scan, its iterator,
    # and the ordered group prepare -> restore -> into_hub -> current load.
    add(OPEN, 41, w.got(save), "Current4save", "one GOT slot to sidecar save predecessor")
    scan, drop = e(0x38c56f0, 537), e(0x38c56f0, 3594)
    check(scan == e(0x38c51f0, 40) and fde[scan]["end"] - scan == 2960, "checkpoint scan")
    check(drop == e(0x3d5dab0, 445) == e(0x3d5dab0, 474) and
          fde[drop]["end"]-drop == 123, "32-byte candidate iteration")
    add(OPEN, 62, scan, "scan", "scanner shared with pruning and 0x38c56f0")
    add(OPEN, 664, drop, "IntoIter", "iterator release 0x38c56f0 and 0x3d5dab0 twice")
    chain = 0x434b9f0
    for k, ref, role in [(389, 323, "prepare"), (422, 352, "restore"),
                         (437, 367, "into_hub"), (454, 389, "Current4load")]:
        add(OPEN, k, e(chain, ref), role, f"reopen sibling {chain:#x}+{ref}")
    check(w.got(load) == e(chain, 389), "load GOT")
    prepare, hub = e(chain, 323), e(chain, 367)
    owned = e(prepare, 639)
    check(owned == e(hub, 733) == e(hub, 1194), "ownership cleanup")
    add(OPEN, 727, owned, "OwnedHome", "preflight and both hub release paths")
    msg, table = e(hub, 872), e(hub, 879)
    check(w.read(msg, 43) == b"called `Result::unwrap()` on an `Err` value" and
          w.relative.get(table) == 0x38f5e80 and
          w.read(table+8, 16, ".data.rel.ro") == struct.pack("<QQ", 8, 8) and
          e(hub, 902) == old[OPEN, 572], "anyhow diagnostic identity")
    add(OPEN, 542, msg, "rodata", "same Result unwrap message as into_hub")
    add(OPEN, 549, table, "data.rel.ro", "same anyhow table as into_hub")
    known, result, option = w.locations(b"l1/src/evm/evm_db.rs")
    check(known[0] == e(load, 173) and result[0]+24 == option[0]
          and result[1] < option[1] < known[1] and result[2] == option[2], "unwrap source order")
    add(OPEN, 556, result[0], "data.rel.ro", "earlier of adjacent EVM unwrap Locations")
    add(OPEN, 591, option[0], "data.rel.ro", "later of adjacent EVM unwrap Locations")
    check(len(selected) == 59, "coverage")
    return {a: [selected[a, k] for k in objects[a][2]] for a in objects}


def assemble(raw, address, fields):
    out = bytearray(raw)
    for f in fields:
        k = f["offset"]
        check(out[k:k+4] == bytes(4), "field already occupied")
        struct.pack_into("<i", out, k, f["predicted_va"] + f["addend"] - address - k)
    return bytes(out)


def proof_controls(w, objects, runtime):
    cases = []
    def reject(label, fn):
        try:
            fn()
        except ValueError:
            cases.append(label)
        else:
            raise AssertionError(label)
    for a in WIDTHS:
        reject("forbid measured source " + hex(a), lambda: w.body(a))
    for label, a, k, alt in [
        ("wrong diagnostic group", 0x422ed40, 667, 0x4773fc0),
        ("wrong indentation pool", 0x422ed40, 416, 0x4659e5),
        ("crossed error roles", 0x422f320, 642, 0x422f670),
        ("wrong RMP display", 0x15058c0, 35, 0x64e01a8),
        ("different I/O child", 0x4232760, 49, 0x150c590),
        ("wrong location anchor", 0x38c2690, 173, 0x646ec68),
        ("different borrowed formatter", 0x38c2690, 124, 0x46dd7f0),
        ("different checkpoint scan", 0x38c56f0, 537, 0x25d3f20),
        ("mismatched owner release", 0x38b3ad0, 1194, 0x38f5e80),
        ("different unwrap table", 0x38b3ad0, 879, 0x646ead8),
        ("save instead of load", 0x434b9f0, 389, w.got(0x38c2e00)),
    ]:
        w.patch[a, k] = alt
        reject(label, lambda: predict(w, objects, runtime))
        w.patch.clear()
    for label, a, k, alt in [
        ("swap serializers", WRITE, 323, "json"),
        ("swap pack releases", ERROR, 167, "io_drop"),
    ]:
        field = one(f for f in w.compiler["hashes" if a == WRITE else "pack_error"]["fields"] if f[0] == k)
        field[2], original = alt, field[2]
        reject(label, lambda: predict(w, objects, runtime))
        field[2] = original
    return cases


def compare(data, proposals, controls, witness, compiler):
    """Only here read target bodies and previous placement results."""
    text = one(s for s in sections(data) if s["name"] == ".text")
    old_blob = (WAVE / "placed.bin").read_bytes()
    old_rows = read_json(WAVE / "comparison.json")["records"]
    rows, blob = [], bytearray()
    count = collections.Counter()
    for a, (wid, raw, fields, prior, output) in proposals.items():
        k = a - text["address"] + text["offset"]
        n = len(raw)
        body = data[k:k+n]
        old = one(r for r in old_rows if r["id"] == wid)
        pos = old["source_offset"]
        check(prior == old_blob[pos:pos+n] and old["source_body_sha256"] == sha(prior),
              "Wave 4 replay")
        residual = [f for f in fields if not f["wave4"]]
        check([f["offset"] for f in residual] == [f["offset"] for f in old["relocations"]],
              "Wave 4 field set")
        check(sha(body) == old["target_body_sha256"] and body == output, "whole-body mismatch")
        positions = [i for i in range(n) if prior[i] != output[i]]
        check(all(any(f["offset"] <= k < f["offset"] + 4 for f in residual) for k in positions),
              "non-residual change")
        # Actual operand mutations, compared to the unmasked target. Preserve every tested offset.
        for f in fields:
            j = f["offset"]
            corrupted = dict(f, predicted_va=f["predicted_va"]+1)
            changed = [corrupted if z is f else z for z in fields]
            alt = assemble(raw, a, changed)
            check(alt != body and alt[j:j+4] != body[j:j+4], "wrong destination accepted")
            count["destination +1"] += 1
        check(assemble(raw, a+1, fields) != body, "wrong base accepted")
        count["base +1"] += 1
        check(output[:-1] != body and output != data[k+1:k+1+n], "boundary control")
        count["truncated"] += 1
        count["window +1"] += 1
        row = dict(id=wid, start=a, end=a+n, size=n, owner=OWNERS[a], source_offset=len(blob),
                   raw_sha256=sha(raw), prior_sha256=sha(prior), placed_sha256=sha(output),
                   target_body_sha256=sha(body), compiler_equal=sum(b == c for b, c in zip(body, raw)),
                   previous_equal=n-len(positions), promoted=len(residual), changed_bytes=positions,
                   fields=fields, relocations=[])
        if a in (WRITE, ERROR):
            role = "hashes" if a == WRITE else "pack_error"
            frame = witness.im.frame(a)
            check(frame_digest(frame) == compiler[role]["unwind_sha256"], "unwind difference")
            row["unwind"] = dict(compiler=role, equal=list(uc.FIELDS),
                                 frame_sha256=frame_digest(frame), sites=frame["sites"])
        print(f"{a:#x} {row['owner']} bytes {n} original {row['compiler_equal']} "
              f"wave4 {row['previous_equal']} placed {n} new fields {len(residual)}/{len(fields)} "
              f"sha256 {sha(output)}")
        rows.append(row)
        blob.extend(output)
    original, before, total, promoted = [sum(r[k] for r in rows)
                                          for k in ("compiler_equal", "previous_equal", "size", "promoted")]
    check((before, total, promoted) == (1837, 1947, 31), "unexpected totals")
    print(f"Raw compiler {original} Wave 4 {before} complete {total} gain {total-before}")
    print("New fields", promoted, "prior fields", 59-promoted, "remaining masks 0")
    print("Controls", len(controls) + sum(count.values()), "witness and input", len(controls), dict(count))
    print("Compiler exception comparisons", "0x422f030 and 0x422f740", " ".join(uc.FIELDS))
    result = dict(target="node115", target_sha256=NODE, records=rows, size=len(blob),
                  previous_equal=before, gained=len(blob)-before, added_fields=promoted,
                  compiler_sha256=sha((HERE/"compiler.json").read_bytes()),
                  placement_controls=count, witness_controls=controls, witnesses=witness.report(),
                  placed_sha256=sha(blob))
    return {"placed.bin": bytes(blob), "records.json": (json.dumps(result, indent=2, sort_keys=True)
                                                         + "\n").encode()}


def run():
    data = Path(uc.TARGET).read_bytes()
    check(sha(data) == NODE, "node digest")
    print("Linux x86-64 #115", NODE)
    objects, runtime = source_inputs()
    w = Witness(sanitized(data))
    fields = predict(w, objects, runtime)
    proposals = {}
    for a, (wid, raw, _) in objects.items():
        previous = assemble(raw, a, [f for f in fields[a] if f["wave4"]])
        proposals[a] = (wid, raw, fields[a], previous, assemble(raw, a, fields[a]))
    check(sum(map(len, fields.values())) == 59, "compiler fields")
    print("Withheld bytes", sum(WIDTHS.values()), "predicted digest", sha(b"".join(
        entry[-1] for entry in proposals.values())))
    print("Non-target compiler matches", {k: len(v) for k, v in sorted(w.peers.items())})
    controls = proof_controls(w, objects, runtime)
    check(fields == predict(w, objects, runtime), "control restoration")
    return compare(data, proposals, controls, w, w.compiler)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    for name, expected in run().items():
        path = HERE / name
        if args.write:
            path.write_bytes(expected)
        check(path.read_bytes() == expected, f"different {name}")
        print(sha(expected), name)
