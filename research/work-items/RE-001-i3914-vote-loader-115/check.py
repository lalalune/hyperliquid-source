"""RE-001 #3914. Vote loader callers, compiler frames and unit-key behavior on #115."""
from hashlib import sha256
import json
from pathlib import Path
import re
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as uc
import x86_115 as x

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x1D13820, 0x1D14101
TREE, COUNT, ITER, LEAF, ROWS = (x.HEAP_BASE + i for i in (0, 256, 512, 2048, 8192))
# Caller, call instruction offset, callee, from the inventory's three roots.
EDGES = (
    (0x17F5F80, 0x348, 0x1AC6FD0), (0x17F5F80, 0x12CC, 0x1AC6FD0),
    (0x1AC6FD0, 0x135, 0x27AF260), (0x1AC6FD0, 0x1E3, 0x27D6C70),
    (0x1AC6FD0, 0x4F8, 0x27D4C80), (0x1F48870, 0x3A1, 0x2D83530),
    (0x1F48870, 0x66C, 0x2D83530), (0x2D83530, 0xF1, 0x27D57D0),
    (0x2D83530, 0x235, 0x2799D90), (0x2799D90, 0x190, 0x2D9A9F0),
    (0x27AF260, 0x237, 0x2D9A9F0), (0x27D4C80, 0x1F1, 0x2D9A9F0),
    (0x27D57D0, 0x190, 0x2D9A9F0), (0x27D6C70, 0x1ED, 0x2D9A9F0),
    (0x2D9A9F0, 0x58, 0x23A0E80), (0x23A0E80, 0xD2, START),
    (0x28B02B0, 0x109C, 0x2DB0E70), (0x2DB0E70, 0xBE, 0x23B53B0),
    (0x23B53B0, 0xE8, START),
)


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def pack(frame):
    return json.loads(json.dumps({k: v.hex() if isinstance(v, bytes) else v
                                 for k, v in frame.items() if k in (*uc.FIELDS, "sites", "filters")}))


def compiled(directory, expected, control=False):
    hits = []
    for file in directory.glob("probe.probe.*.rcgu.o"):
        obj = uc.Object(file.read_bytes())
        for names, sec, pos, size in obj.functions():
            if not any("9bulk_push" in n for n in names):
                continue
            raw, _ = obj.body(sec, pos, size)
            fields = []
            for off, (kind, sym, add) in sorted(obj.relocations(sec).items()):
                if pos <= off < pos + size:
                    label = re.sub(r"\.llvm\.\d+$", "", obj.text(obj.syms[sym][0]))
                    fields.append((off - pos, kind, add, label))
            if not control:
                require(expected["symbol"] in names, "monomorphization")
                reloc = [(r["offset"], r["kind"], r["addend"], b["symbol"]) for r, b in
                         zip(expected["relocations"], expected["resolution"], strict=True)]
                require(fields == reloc, "compiler fields")
            hits.append((raw, pack(obj.frame(sec, pos))))
    result, = hits
    return result


def verify(builds=None):
    import capstone
    node = uc.load_target()
    require(uc.SHA256 == SHA and node.fdes[START]["end"] == END, "target")
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for caller, off, dest in EDGES:
        pc = caller + off
        data = node.body(caller, node.fdes[caller]["end"] - caller)
        sites = {ins.address for ins in md.disasm(data, caller) if ins.mnemonic == "call"}
        require(pc in sites and data[off] == 0xE8 and dest in node.fdes and
                pc + 5 + struct.unpack_from("<i", data, off + 1)[0] == dest, f"edge {pc:#x}")
    print("checked direct edges", len(EDGES), "loader calls", [hex(a+b) for a, b, c in EDGES if c == START])
    doc = json.loads((HERE / "records.json").read_text(encoding="utf-8"))
    row, = doc["records"]
    raw = (HERE / "bodies.bin").read_bytes()
    require(doc["target_sha256"] == SHA and (row["start"], row["end"]) == (START, END)
            and sha256(raw).hexdigest() == row["source_body_sha256"], "body binding")
    target = node.body(START, END - START)
    covered = set()
    for field, binding in zip(row["relocations"], row["resolution"], strict=True):
        off = field["offset"]
        require(off == binding["offset"] and field["kind"] in (2, 4, 9) and field["width"] == 4
                and field["addend"] == -4 and raw[off:off+4] == bytes(4), "field")
        dest = START + off + 4 + struct.unpack_from("<i", target, off)[0]
        require(dest == binding["field_target"], "destination")
        covered.update(range(off, off + 4))
    require(len(covered) == 196 and len(raw) == len(target)
            and all(i in covered or b == target[i] for i, b in enumerate(raw)), "fixed bytes")
    frame = pack(node.frame(START))
    saved = HERE / "frames.json"
    if builds:
        first = compiled(builds / "first", row)
        require(first == compiled(builds / "second", row) == (raw, frame), "rebuild or unwind")
        other, control = compiled(builds / "control", row, True)
        require(len(other) == 2249 and control["lsda"] != frame["lsda"], "partition control")
        print("two builds agree, control bytes", len(other), "control LSDA differs")
        if not saved.exists():
            saved.write_text(json.dumps(first[1], indent=1) + "\n", encoding="utf-8")
    require(json.loads(saved.read_text(encoding="utf-8")) == frame, "compiler frame")
    print("CFA bytes", len(frame["cfa"]) // 2, "LSDA bytes", len(frame["lsda"]) // 2,
          "call sites", len(frame["sites"]))


class Loader(x.Machine):
    def copy(self):
        r = self.regs
        require(r[x.RDX] in (264, 304), "copy length")
        self.memory.copy(r[x.RDI], r[x.RSI], r[x.RDX])
        r[x.RAX] = r[x.RDI]

    def free(self):
        self.frees.append(tuple(self.regs[k] for k in (x.RDI, x.RSI, x.RDX)))

    def trial(self, n):
        self.frees = []
        self.real = {0x282B3D0, 0x24FD190, 0x277C620, 0x1C56B50}
        m = self.memory
        m.reset(65536)
        for slot, hook in ((0x64DF568, Loader.copy), (0x64DF508, Loader.copy), (0x64DF4A0, Loader.free)):
            m.statics[slot] = slot
            self.slots[slot] = hook
        m.put_bytes(TREE, struct.pack("<QQ", LEAF, 0))
        m.write(COUNT, 8, 0)
        m.put_bytes(ITER, struct.pack("<Q", 136) + bytes(264)
                    + struct.pack("<QQQQ", ROWS, ROWS, n, ROWS + n * 272))
        m.put_bytes(LEAF, bytes(3008))
        expected = []
        for i in range(n):
            # Open status, no nested entries. Each empty deque has a distinct
            # synthetic allocation, used only to observe sized release.
            ptr = 0x610000000 + 0x10000 * i
            row = struct.pack("<Q", 134) + bytes([i]) * 232 + struct.pack("<QQQQ", i+1, ptr, 0, 0)
            m.put_bytes(ROWS + i * 272, row)
            if i + 1 < n:
                expected.append((ptr, 304 * (i + 1), 0))
        self.run(START, {x.RDI: TREE, x.RSI: ITER, x.RDX: COUNT})
        require(m.read(COUNT, 8) == m.read(LEAF + 0xBBA, 2) == min(1, n), "leaf count")
        if n:
            require(m.bytes_at(LEAF, 272) == row, "winner")
            expected.append((ROWS, n * 272, 0))
        require(self.frees == expected, "sized releases")
        return len(expected)


def replay():
    image = x.load_image(expected=SHA)
    loader = Loader(image)
    cases = (*range(13), 31, 32, 33, 63, 64, 65)
    releases = sum(loader.trial(n) for n in cases)
    print("unit-key trials", len(cases), "sized releases", releases)
    # A changed stride no longer puts the right length at the free boundary.
    at = 0x1D13AD9
    require(loader.read_code(at, 4) == struct.pack("<I", 304), "control location")
    try:
        Loader(image, {at: 0x31}).trial(2)
    except ValueError as err:
        require(str(err) == "sized releases", "unexpected control failure")
        print("rejected 305-byte stride")
    else:
        raise ValueError("missed stride change")


if __name__ == "__main__":
    print("node #115", SHA)
    verify(Path(sys.argv[1]) if len(sys.argv) == 2 else None)
    replay()
