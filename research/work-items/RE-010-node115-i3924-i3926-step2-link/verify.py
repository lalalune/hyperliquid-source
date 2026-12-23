"""MIT. RE-010 #3924 and RE-008 #3926. Static placement on Linux node #115."""
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

import capstone
from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP

sys.path.insert(0, "tools")
from byte_progress import compare
from elf_index import sections

HERE = Path(__file__).resolve().parent
PACKETS = Path("research/work-items")
P = PACKETS / HERE.name
NAMES = PACKETS / "RE-010-node115-i3924-step2-a"
WATCH = PACKETS / "RE-008-node115-i3926-step2-a"
NODE = Path("artifacts/node/115/hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
HYBRID, TREE, ARC = 0x4ddd750, 0x51d7a30, 0x5a8cdb0
LENGTH = {HYBRID: 823, TREE: 501, ARC: 395}
NEAR = 65536


def sha(data):
    return sha256(data).hexdigest()


def read(path):
    return json.loads(path.read_bytes())


def encoded(value):
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()


def offsets(data, pattern):
    at = data.find(pattern)
    while at != -1:
        yield at
        at = data.find(pattern, at + 1)


class Image:
    def __init__(self, raw):
        desc = {x["name"]: x for x in sections(raw)}
        self.va = {k: s["address"] for k, s in desc.items()}

        def section(k):
            s = desc[k]
            return raw[s["offset"]:s["offset"] + s["size"]]

        self.text = bytearray(section(".text"))
        self.start = self.va[".text"]
        for a, n in LENGTH.items():
            i = a - self.start
            assert 0 <= i <= len(self.text) - n
            self.text[i:i+n] = bytes(n)
        hdr = section(".eh_frame_hdr")
        frames = section(".eh_frame")
        base = self.va[".eh_frame_hdr"]
        assert hdr[:4].hex() == "011b033b"
        self.fdes = {}
        for entry, frame in struct.iter_unpack("<ii", hdr[12:]):
            addr = base + entry
            if not self.start <= addr < self.start + len(self.text):
                continue
            loc = base + frame + 8
            delta, size = struct.unpack_from("<iI", frames, loc - self.va[".eh_frame"])
            assert loc + delta == addr and addr not in self.fdes
            self.fdes[addr] = size
        assert all(self.fdes[a] == n for a, n in LENGTH.items())
        self.ro = section(".rodata")
        self.relro = section(".data.rel.ro")
        self.got = range(self.va[".got"], self.va[".got"] + len(section(".got")))
        self.plt = section(".plt")
        self.slots = {}
        syms, names = section(".dynsym"), section(".dynstr")
        for part in (".rela.plt", ".rela.dyn"):
            for off, info, add in struct.iter_unpack("<QQq", section(part)):
                idx = struct.unpack_from("<I", syms, 24 * (info >> 32))[0]
                label = names[idx:names.index(b"\0", idx)].decode()
                self.slots[off] = (info & 0xffffffff, label, add)
        self.cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        self.cs.detail = True

    def body(self, addr):
        n = self.fdes[addr]
        assert all(addr + n <= a or a + k <= addr for a, k in LENGTH.items())
        i = addr - self.start
        return self.text[i:i+n]

    def peers(self, center):
        for addr in self.fdes:
            if addr not in LENGTH and abs(addr - center) <= NEAR:
                yield addr, self.cs.disasm(self.body(addr), addr)

    def got_slot(self, addr):
        slot, = [a for a, r in self.slots.items() if a in self.got and r == (8, "", addr)]
        return slot

    def imports(self):
        cmp_slot, = [a for a, r in self.slots.items() if a in self.got and r == (6, "memcmp", 0)]
        jump, = [a for a, r in self.slots.items() if r == (7, "_Unwind_Resume", 0)]
        base = self.va[".plt"]
        stub, = [base + i for i in offsets(self.plt, b"\xff\x25")
                 if base + i + 6 + struct.unpack_from("<i", self.plt, i+2)[0] == jump]
        assert (stub - base) % 16 == 0
        return {"memcmp": cmp_slot, "resume": stub}


def helpers(img):
    candidates = {}
    for role, witness in read(HERE / "witnesses.json").items():
        source = witness["source"]
        off, n = source["offset"], source["length"]
        with open(source["path"], "rb") as f:
            f.seek(off)
            code = f.read(n)
        assert source["encoding"] == "binary" and len(code) == n
        assert sha(code) == source["body_sha256"]
        fields = witness["offsets"]
        excluded = {j for o in fields for j in range(o, o + 4)}
        assert len(excluded) == 4 * len(fields) and all(0 <= i < n for i in excluded)
        # The observer witness is linked with nonzero PC-relative operands.
        if role != "observer":
            assert all(code[i] == 0 for i in excluded)
        hits = []
        for a, size in img.fdes.items():
            if size != n or a in LENGTH:
                continue
            body = img.body(a)
            if all(c == body[i] or i in excluded for i, c in enumerate(code)):
                hits.append(a)
        assert hits, role
        candidates[role] = hits
    ambiguous = {k: v for k, v in candidates.items() if len(v) > 1}
    assert {k: len(v) for k, v in ambiguous.items()} == {"logger": 6, "writer": 11, "observer": 2}
    bundles = {}
    for addr, code in img.peers(ARC):
        calls = {i.operands[0].imm for i in code
                 if i.mnemonic == "call" and i.operands[0].type == X86_OP_IMM}
        group = {k: calls.intersection(v) for k, v in ambiguous.items()}
        if all(group.values()):
            assert all(len(v) == 1 for v in group.values())
            bundles[hex(addr)] = {k: next(iter(v)) for k, v in group.items()}
    assert len(bundles) >= 2
    selected = next(iter(bundles.values()))
    assert all(group == selected for group in bundles.values())
    logger = selected["logger"]
    assert any(i.mnemonic == "jmp" and i.operands[0].type == X86_OP_IMM
               and i.operands[0].imm == selected["writer"]
               for i in img.cs.disasm(img.body(logger), logger))
    unique = {k: v[0] for k, v in candidates.items() if len(v) == 1}
    return unique | selected, {"helper_candidates": candidates, "drop_peers": bundles}


def literals(img, fields):
    choices = {}
    for row in fields:
        if row["kind"] != 2:
            continue
        d = row["data"]
        if "literal" in d:
            choices["height"] = [img.va[".rodata"] + i for i in offsets(img.ro, d["literal"].encode())]
        else:
            line, col = d["line"], d["column"]
            label = f"location_{line}_{col}"
            path = d["file"].encode()
            raw = struct.pack("<QQII", 0, len(path), line, col)
            assert raw.hex() == d["location"]
            paths = {img.va[".rodata"] + i for i in offsets(img.ro, path)}
            locs = (img.va[".data.rel.ro"] + i for i in offsets(img.relro, raw))
            choices[label] = [a for a in locs if a in img.slots and img.slots[a][:2] == (8, "")
                              and img.slots[a][2] in paths]
    assert len(choices) == 3
    groups = {}
    for addr, code in img.peers(TREE):
        refs = set()
        for ins in code:
            if ins.mnemonic != "lea":
                continue
            src = ins.operands[1]
            if src.type == X86_OP_MEM and src.mem.base == X86_REG_RIP:
                refs.add(ins.address + ins.size + src.mem.disp)
        hits = {k: refs.intersection(v) for k, v in choices.items()}
        if all(hits.values()):
            assert all(len(v) == 1 for v in hits.values())
            groups[hex(addr)] = {k: next(iter(v)) for k, v in hits.items()}
    assert len(groups) >= 2
    selected = next(iter(groups.values()))
    assert all(row == selected for row in groups.values())
    return selected, {"data_candidates": choices, "tree_peers": sorted(groups)}


def role_for(field, symbols):
    name = field["symbol"].removeprefix(".text.")
    if name in symbols:
        return symbols[name]
    if field["kind"] == 2:
        data = field["data"]
        if "literal" in data:
            return "height"
        return f"location_{data['line']}_{data['column']}"
    markers = {
        "_rjem_sdallocx": "sdallocx", "_Unwind_Resume": "resume", "memcmp": "memcmp",
        "16binary_search_by": "binary_search_by", "9from_iter": "from_iter",
        "10dying_next": "dying_next", "9wrap_copy": "wrap_copy",
        "13unwrap_failed": "unwrap_failed", "9panicking5panic": "panic",
        "16panic_in_cleanup": "panic_in_cleanup", "up..Registration": "registration",
        "watch..Release": "observer",
    }
    role, = [role for marker, role in markers.items() if marker in name]
    return role


def place(img, code, endpoints, symbols):
    out = {}
    for a, obj in code.items():
        source = bytes.fromhex(obj.get("source_hex") or obj["source"])
        assert len(source) == LENGTH[a] and sha(source) == obj["source_body_sha256"]
        buf = bytearray(source)
        fields = []
        for raw in obj["relocations"]:
            pos, kind = raw["offset"], raw["kind"]
            assert raw["width"] == 4 and raw["addend"] == -4
            assert kind in (2, 4, 9) and source[pos:pos + 4] == bytes(4)
            role = role_for(raw, symbols)
            dest = endpoints[role]
            if kind == 9 and role != "memcmp":
                dest = img.got_slot(dest)
            struct.pack_into("<i", buf, pos, dest - 4 - (a + pos))
            fields.append(dict(offset=pos, width=4, addend=-4, kind=kind, role=role, destination=dest))
        out[a] = (source, bytes(buf), fields)
    return out


def rebuild(raw):
    img = Image(raw)
    names = read(NAMES / "records.json")["functions"]
    arc, logger, tree = read(WATCH / "records.json")["records"]
    code = {a: names[hex(a)] for a in (HYBRID, TREE)} | {ARC: arc}
    # The writer shim is also the tail jump of the local optional logger.
    writer, = [x["symbol"] for x in logger["relocations"] if "watch..Release" in x["symbol"]]
    symbols = {
        code[TREE]["symbol"]: "tree", names["0x4d348f0"]["symbol"]: "remove_kv_tracking",
        tree["symbol"]: "map_drop", logger["symbol"]: "logger", writer: "writer",
    }
    chosen, adjacent = helpers(img)
    data, peers = literals(img, code[TREE]["relocations"])
    endpoints = chosen | data | img.imports() | {"tree": TREE}
    placed = place(img, code, endpoints, symbols)
    return placed, adjacent | peers | {"endpoints": endpoints}


def hybrid_prior(source, target):
    return dict(
        id="node115-i3924-display-hybrid-remove-4ddd750", component="action-dispatch",
        label="L1Map::remove for display names, 20-byte key and String (0x4ddd750)",
        target="node115", start=HYBRID, end=HYBRID + len(source), target_body_sha256=sha(target),
        source_kind="first-party clean-room rebuild",
        boundary_basis="Complete FDE and rustc STT_FUNC, timed and recording display-name callers",
        source=dict(path=str(P / "hybrid.hex"), encoding="hex", offset=0,
                    length=len(source), body_sha256=sha(source)),
        evidence=str(NAMES / "records.json"),
        relocations=dict(path=str(NAMES / "records.json"),
                         pointer=["functions", hex(HYBRID), "relocations"]),
    )


def main():
    if not __debug__ or sys.argv[1:] not in ([], ["--record"]):
        raise SystemExit("Use Python with assertions enabled. --record is for initial capture.")
    raw = NODE.read_bytes()
    assert sha(raw) == SHA
    print(P.name, "node #115", SHA)
    bodies, proof = rebuild(raw)
    print("Tree peers", len(proof["tree_peers"]), "drop peers", len(proof["drop_peers"]))
    # A second resolution with erased input bodies must give identical output.
    text, = [s for s in sections(raw) if s["name"] == ".text"]
    shift = text["offset"] - text["address"]
    altered = bytearray(raw)
    for a, n in LENGTH.items():
        altered[a+shift:a+shift+n] = b"\xcc" * n
    assert rebuild(altered) == (bodies, proof)
    print("Replacing all three input bodies leaves every resolution unchanged")
    del altered
    priors = {TREE: read(NAMES / "candidate.json")["windows"][0],
              ARC: read(WATCH / "candidate.json")["windows"][0]}
    merged, rows, records = bytearray(), [], []
    controls = 0
    for a, (source, placed, fields) in bodies.items():
        target = raw[a+shift:a+shift+LENGTH[a]]
        assert placed == target
        if a == HYBRID:
            priors[a] = hybrid_prior(source, target)
        prior = priors[a]
        assert prior["start"] == a and prior["end"] == a + len(source)
        assert prior["source"]["body_sha256"] == sha(source)
        assert prior["target_body_sha256"] == sha(target)
        stats = compare(source, target, fields)
        assert stats["relocation_qualified"] and not stats["raw_equal"]
        for field in fields:
            shifted = bytearray(placed)
            j = field["offset"]
            struct.pack_into("<i", shifted, j, field["destination"] - 4 - (a + j) + 1)
            assert shifted != target
            controls += 1
        print(hex(a), len(source), "raw", stats["raw_equal_bytes"],
              "fixed", stats["equal_non_relocation_bytes"], "fields", len(fields),
              "placed", len(placed))
        offset = len(merged)
        records.append(dict(start=a, end=a+len(placed), source_offset=offset,
                            source_body_sha256=sha(placed), unplaced_sha256=sha(source),
                            target_body_sha256=sha(target), fields=fields, unplaced=stats))
        row = prior | dict(
            source_kind="Rust 1.95.0 object placed using disjoint FDE witnesses and ELF imports",
            boundary_basis=f"Complete FDE and STT_FUNC. {len(fields)} compiler fields placed with "
                           "three bodies withheld. Conditional on helper roles and comparison bases.",
            source=dict(path=str(P / "placed.bin"), encoding="binary", offset=offset,
                        length=len(placed), body_sha256=sha(placed)),
            evidence=str(P / "records.json"), relocations=None, prior_candidate=prior)
        merged.extend(placed)
        rows.append(row)
    assert controls == 36 and len(merged) == 1719
    print("Wrong bindings rejected", controls)
    results = dict(node115=SHA, inputs={str(path): sha(path.read_bytes()) for path in
                   (NAMES / "records.json", WATCH / "records.json", NAMES / "candidate.json",
                    WATCH / "candidate.json")}, witnesses=sha((HERE / "witnesses.json").read_bytes()),
                   proof=proof, records=records, controls=controls)
    for name, data in {
        "records.json": encoded(results), "placed.bin": bytes(merged),
        "hybrid.hex": (bodies[HYBRID][0].hex() + "\n").encode(),
        "placed-candidates.json": encoded(dict(schema_version=1, windows=rows)),
    }.items():
        if sys.argv[1:]:
            (HERE / name).write_bytes(data)
        assert (HERE / name).read_bytes() == data, name
        print(sha(data), name)


if __name__ == "__main__":
    main()

