"""RE-001 #3914. Compare the three compiled objects together under the #115 named approval cases."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import random
import re
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as uw
import x86_115 as cpu
from byte_progress import require

EXEC = HERE.parent / "RE-001-i3914-l1-shared-agent-named-approve-exec/verify.py"
spec = importlib.util.spec_from_file_location("approval_115", EXEC)
cases = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cases)
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
APPROVE, INSERT, VACANT = 0x3BE7200, 0x3900D60, 0x370CDC0
BASE = {APPROVE: 0x10000000, INSERT: 0x10010000, VACANT: 0x10020000}
SIZES = {APPROVE: 1942, INSERT: 389, VACANT: 285}
RECORD = HERE / "link.json"
ORIGINAL = json.loads((HERE / "records.json").read_text())


def symbol_name(obj, index):
    name, _, section, _, _ = obj.syms[index]
    return re.sub(r"\.llvm\.\d+$", "", obj.text(name) or obj.section_name(section))


def extract(folder, target):
    objects = []
    for path in folder.glob("release/deps/agent_named_probe-*.agent_named_probe.*rcgu.o"):
        obj = uw.Object(path.read_bytes())
        for names, section, off, size in obj.functions():
            if size in SIZES.values():
                objects.append((obj, names, section, off, size))
    rows = {}
    for address, size in SIZES.items():
        symbol = {APPROVE: "13approve_named17h", INSERT: "6insert17h", VACANT: "12insert_entry17h"}[address]
        (obj, names, sec, off, _), = [entry for entry in objects if entry[4] == size
                                     and any(symbol in s for s in entry[1])]
        raw, mask = obj.body(sec, off, size)
        fields = [[p-off, kind, add, symbol_name(obj, index)] for p, (kind, index, add)
                  in sorted(obj.relocations(sec).items()) if off <= p < off+size]
        require(mask == tuple((p, 4) for p, *_ in fields), "compiler masks")
        frame = obj.frame(sec, off)
        want = target.frame(address)
        require(all(frame[k] == want[k] for k in (*uw.FIELDS, "sites", "filters")), "unwind comparison")
        i, pos, end, (cie, _), cie_at = obj._sites[sec, off]
        fde = obj.section(i)[pos:end]
        frame_rels = obj.relocations(i)
        require(obj.place(frame_rels[pos+8]) == (sec, off), "FDE code binding")
        rels = [[p-pos, k, add] for p, (k, _, add) in sorted(frame_rels.items()) if pos <= p < end]
        lsda = b""
        if frame["lsda"] is not None:
            table, start = obj.place(frame_rels[pos+17])
            lsda = obj.section(table)[start:start+len(frame["lsda"])]
            require(not obj.relocations(table), "LSDA relocation")
        rows[address] = dict(symbol=names[0], fields=fields, body=raw.hex(), cie=cie.hex(),
                             cie_offset=cie_at, fde=fde.hex(), fde_offset=pos, fde_fields=rels,
                             lsda=lsda.hex(), personality=frame["personality"])
    for parent, offset, child in ((APPROVE, 0x60A, INSERT), (INSERT, 0x166, VACANT)):
        require([offset, 4, -4, rows[child]["symbol"]] in rows[parent]["fields"], "child symbol")
    return rows


def unwind(address, record, target):
    info, want = target.fdes[address], target.frame(address)
    cie = bytes.fromhex(record["cie"])
    blank, _ = uw.blank_personality(cie, target.cies[info["cie"]]["augmentation"])
    require(blank == want["cie"] and record["personality"] == want["personality"], "CIE or personality")
    fde = bytearray.fromhex(record["fde"])
    require(struct.unpack_from("<I", fde, 4)[0] == record["fde_offset"]+4-record["cie_offset"],
            "CIE back reference")
    struct.pack_into("<I", fde, 4, info["fde"]+4-info["cie"])
    refs = {8: address}
    if info["lsda"] is not None:
        refs[17] = info["lsda"]
    require(record["fde_fields"] == [[p, 2, 0] for p in refs], "frame fields")
    for p, value in refs.items():
        require(fde[p:p+4] == bytes(4), "frame placeholder")
        struct.pack_into("<i", fde, p, value-info["fde"]-p)
    require(fde == target._record_bytes(info["fde"]), "placed frame")
    lsda = bytes.fromhex(record["lsda"])
    require(lsda == (want["lsda"] or b""), "exception table")
    print(hex(address), "FDE", hex(info["fde"]), len(fde), "LSDA", len(lsda), "sites", len(want["sites"] or ()))


def bind(rows, target):
    """PC-relative fields only. Reserve separate interpreter addresses for the three objects."""
    images = {}
    for address, row in rows.items():
        code = bytearray.fromhex(row["body"])
        n = SIZES[address]
        require(len(code) == n and target.fdes[address]["end"] == address+n, "function extent")
        node = target.body(address, n)
        if address == APPROVE:
            require(code == (HERE / "unlinked.bin").read_bytes(), "approval body")
            kinds = {"PC32": 2, "PLT32": 4, "GOTPCREL": 9}
            require(row["fields"] == [[o, kinds[k], a, name] for o, k, a, name in
                    ORIGINAL["relocations"]], "approval fields")
        else:
            sites = ([(70, 9), (358, 4)] if address == INSERT else
                     [(86, 4), (120, 9), (256, 9), (263, 2), (270, 2), (281, 9)])
            require([r[:3] for r in row["fields"]] == [[o, k, -4] for o, k in sites], "helper fields")
            require(uw.same_code(bytes(code), [(o, 4) for o, _ in sites], node), "helper body")
        for p, kind, addend, name in row["fields"]:
            require(code[p:p+4] == bytes(4), "input placeholder")
            dest = address+p+4+struct.unpack_from("<i", node, p)[0]
            if address == APPROVE:
                require(hex(dest) == ORIGINAL["destinations"][hex(p)], "measured operand")
            if dest in BASE:
                require(kind == 4 and addend == -4 and name == rows[dest]["symbol"], "direct edge")
            # Measured effective destination includes the symbol's interior offset.
            struct.pack_into("<i", code, p, BASE.get(dest, dest) - (BASE[address]+p+4))
        images[BASE[address]] = bytes(code)
        unwind(address, row, target)
    return images


class Run(cases.Harness):
    def __init__(self, image, code=None):
        super().__init__(image)
        self.code = code or {}
        self.parent = BASE[APPROVE] if code else APPROVE
        self.child = BASE[INSERT] if code else INSERT
        if code:
            # Only instruction fetches use this virtual range. Data stays in the #115 environment.
            default = self.m.read_code
            def fetch(va, count):
                block = va & ~0xffff
                if block in self.code:
                    start = va - block
                    require(start < len(self.code[block]), "instruction fetch past compiler body")
                    return self.code[block][start:start+count]
                return default(va, count)
            self.m.read_code = fetch

        step = self.m.step
        def trace(row):
            if self.active and row.va in self.points:
                self.trace.append((self.points[row.va], tuple(self.m.regs)))
            return step(row)
        self.points = {self.parent+0x5D3: "source", self.parent+0x5E2: "copy",
                       self.parent+0x609: "call", self.child+0x130: "reload",
                       self.parent+0x60E: "returned"}
        self.active = False
        self.m.step = trace

    def call(self, entry, args):
        if entry != APPROVE:
            return super().call(entry, args)
        self.trace = []
        self.active = True
        self.m.real = (cases.REACH - BASE.keys()) | self.code.keys() if self.code else cases.REACH
        result = self.m.run(self.parent, args)
        self.active = False
        return result


def differences(before, after):
    return {r for r in range(16) if before[r] != after[r]}


def check_case(i, case, node, probe, expected):
    left, right = node.run(case), probe.run(case)
    require("panic" not in left and left == right and cases.view(left) == cases.view(cases.model(case)),
            f"approval result {i}")
    require(node.live == probe.live, "live allocations")
    for at, size in node.live.items():
        require(node.get(at, size) == probe.get(at, size), "live bytes")
    require(node.get(cases.TRACKER, cases.TRACKER_SIZE) == probe.get(cases.TRACKER, cases.TRACKER_SIZE),
            "tracker bytes")
    require(cases.tsv_line(i, case, right) == expected, f"saved vector {i}")
    if not node.trace:
        require(not probe.trace, "extra insertion")
        return "no replacement"
    names = ["source", "copy", "call", "reload", "returned"]
    require([name for name, _ in node.trace] == [name for name, _ in probe.trace] == names, "trace order")
    for (name, a), (_, b) in zip(node.trace, probe.trace):
        allowed = {"copy": {cpu.RAX, cpu.RCX}, "call": {cpu.RCX}}.get(name, set())
        require(differences(a, b) <= allowed, f"register drift at {name}")
    regs = node.trace[0][1]
    require(regs[cpu.RAX] in (regs[cpu.RSP]+0xA4, cases.MAX_TIME), "timestamp origin")
    return "maximum" if regs[cpu.RAX] == cases.MAX_TIME else "stack"


def replay(image, images):
    cases.facts(image)
    funcs, slots = cases.reach(image)
    cases.REACH = frozenset(funcs)
    cases.SLOT_REAL.update(slots)
    rng = random.Random(3914_0009)
    inputs = cases.fixed_cases() + [cases.make_case(rng, i) for i in range(600)]
    native, rebuilt = Run(image), Run(image, images)
    vectors = cases.VECTORS.read_bytes()
    stored = json.loads((EXEC.parent / "records.json").read_text())["vectors"]
    require(hashlib.sha256(vectors).hexdigest() == stored["sha256"], "vector file")
    totals, changed = {}, {}
    for i, (case, expected) in enumerate(zip(inputs, vectors.decode().splitlines()[2:], strict=True)):
        key = check_case(i, case, native, rebuilt, expected)
        totals[key] = totals.get(key, 0)+1
        for (name, a), (_, b) in zip(native.trace, rebuilt.trace):
            changed[name] = changed.get(name, 0) + int(a != b)
    print("register differences", changed)
    require(changed == {"source": 0, "copy": 143, "call": 143, "reload": 0, "returned": 0},
            "register differences")
    for symbol, offset, old, new in ((APPROVE, 0x5D5, 8, 4), (INSERT, 0x12F, 24, 16),
                                     (VACANT, 0xC5, 24, 8)):
        address = BASE[symbol]
        altered = bytearray(images[address])
        require(altered[offset] == old, "mutation input")
        altered[offset] = new
        bad = Run(image, {**images, address: bytes(altered)})
        for i, case in enumerate(inputs):
            result = cases.run_safe(bad, case)
            if "error" in result or "panic" in result or cases.view(result) != cases.view(cases.model(case)):
                print("rejected", hex(symbol), hex(offset), "case", i)
                break
        else:
            raise ValueError("undetected mutation")
    print(len(inputs), "cases", totals)
    return totals


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--builds", type=Path)
    parser.add_argument("--write", action="store_true")
    options = parser.parse_args()
    require(uw.SHA256 == cases.SHA == SHA, "target digest")
    print("node #115", SHA)
    target = uw.load_target()
    if options.builds:
        rows = extract(options.builds / "first", target)
        require(rows == extract(options.builds / "second", target), "different builds")
    else:
        require(not options.write, "two builds required")
        rows = {int(k): v for k, v in json.loads(RECORD.read_text()).items()}
    for address, row in rows.items():
        code = bytes.fromhex(row["body"])
        native = target.body(address, len(code))
        count = sum(x == y for x, y in zip(code, native))
        print(hex(address), "code", len(code), "raw equal", count, "rel32", len(row["fields"]))
    images = bind(rows, target)
    totals = replay(cpu.Image(target.data), images)
    require(totals == {"stack": 137, "maximum": 6, "no replacement": 509}, "path counts")
    if options.write:
        RECORD.write_text(json.dumps(rows, indent=2, sort_keys=True)+"\n")
    require(json.loads(RECORD.read_text()) == {str(a): v for a, v in rows.items()}, "record drift")


if __name__ == "__main__":
    main()
