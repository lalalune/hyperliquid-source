"""From the checkout root, after make fde-index. --emit writes the packet and shard."""
import hashlib
import json
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import tempfile

import capstone as cs

sys.path.insert(0, "tools")
from byte_progress import compare, load_registry

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
SHARD = Path("research/byte-windows/foundation-lower-drop-pairs.json")
INDEX = Path("research/byte-windows.json")
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
EMIT = sys.argv[1:] == ["--emit"]
if sys.argv[1:] and not EMIT:
    raise SystemExit("only --emit is supported")
extract = runpy.run_path(str(HERE.parents[1] / "build.py"))["obj_functions"]
elf = Path("artifacts/node/115/hl-node").read_bytes()
decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def check(ok, msg):
    if not ok:
        raise ValueError(msg)


def build():
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run(["rustc", "+1.95.0", "--target", "x86_64-unknown-linux-gnu",
                        "--edition=2021", "--crate-type", "staticlib", "--emit=obj",
                        "-C", "opt-level=3", "-C", "overflow-checks=true", "-C", "lto=thin",
                        "-C", "codegen-units=1", "-C", "save-temps", "--out-dir", tmp,
                        str(HERE / "probe.rs")], check=True)
        obj, = Path(tmp).glob("probe.probe.*-cgu.0.rcgu.o")
        return extract(obj, "drop_in_place")


def resolve(raw, va, rel):
    return [va + r["offset"] + struct.unpack_from("<i", raw, r["offset"])[0] - r["addend"]
            for r in rel]


def schedule(src, dst, rel):
    # Diagnostic for the uncredited child only. Keep both original byte streams intact.
    if len(src) != len(dst):
        return False
    masked = {r["offset"] + k for r in rel for k in range(4)}
    a = list(decoder.disasm(src, 0))
    b = list(decoder.disasm(dst, 0))
    if len(a) != len(b) or sum(i.size for i in a) != len(src) or sum(i.size for i in b) != len(dst):
        return False
    swaps = []
    i = 0
    while i < len(a):
        x, y = a[i], b[i]
        if x.address != y.address:
            return False
        if x.size == y.size and all(u == v or x.address + j in masked
                                    for j, (u, v) in enumerate(zip(x.bytes, y.bytes))):
            i += 1
            continue
        if i+1 >= len(a) or x.bytes != b[i+1].bytes or a[i+1].bytes != y.bytes:
            return False
        swaps.append((x.mnemonic, x.op_str, y.mnemonic, y.op_str))
        i += 2
    mov = ("mov", "eax, 0", "mov", "rdi, rbx")
    return swaps == [mov, ("xor", "r13d, r13d", "xor", "eax, eax"), mov]


def read(s, n):
    return elf[s-0x1000:s-0x1000+n]


def encode(value):
    return (json.dumps(value, ensure_ascii=False, separators=(",", ":")) + "\n").encode()


check(sha(elf) == TARGET, "wrong release")
log = (HERE.parent / "offline.log").read_bytes()
check(subprocess.check_output([sys.executable, str(HERE.parent / "verify.py")]) == log, "edge replay")
fs = build()
wrappers = {k: v for k, v in fs.items() if "probe..Rows" in k}
check(len(wrappers) == 11, "layout inventory")
reg = load_registry(".")
windows = [w for w in reg["windows"] if w["target"] == "node115"]
by_start = {w["start"]: w for w in windows}
records, selected, offsets, bindings = [], [], {}, {}
blob = bytearray()
evidence = str(HERE / "records.json")
print("start end stride tail source_offset raw bytes child_bytes child_diffs")
for line in log.decode().splitlines()[1:]:
    row = line.split()
    s, e, stride, t, n = (int(row[i], 0) for i in (0, 1, 2, 6, 8))
    ident = f"node115-lower-paired-drop-{s:x}"
    check(not any(w["start"] < e and s < w["end"] and w["id"] != ident for w in windows), hex(s))
    check(by_start[t]["end"] == t+n and "btree" in by_start[t]["label"].lower(), "child range")
    dst, child = read(s, e-s), read(t, n)
    hits = []
    for name, (src, rel) in wrappers.items():
        if len(src) != len(dst) or not compare(src, dst, rel)["relocation_qualified"]:
            continue
        callee = rel[0]["symbol"].removeprefix(".text.")
        body, cr = fs[callee]
        if schedule(body, child, cr):
            hits.append((name, src, rel, callee, body, cr))
    (name, src, rel, callee, body, cr), = hits
    check(bindings.setdefault(name, t) == t, "same source with different destination")
    check([r["kind"] for r in rel] == [4, 9] and rel[1]["symbol"] == "_rjem_sdallocx", name)
    check(resolve(dst, s, rel) == [t, 0x64df4a0], "parent edge")
    check(resolve(child, t, cr) == [0x64df4a0]*4 + [int(row[11], 16), 0x64df830], "child edges")
    check([r["symbol"] for r in cr[:4]] == ["_rjem_sdallocx"]*4 and "unwrap_failed" in cr[-1]["symbol"], callee)
    bad = bytes([dst[0] ^ 1]) + dst[1:]
    check(not compare(src, bad, rel)["relocation_qualified"], "opcode control")
    for r in rel:
        bad = bytearray(dst)
        bad[r["offset"]] ^= 1
        check(resolve(bad, s, rel) != [t, 0x64df4a0], "edge control")
    mask = {r["offset"] + k for r in cr for k in range(4)}
    diffs = [j for j in range(n) if j not in mask and body[j] != child[j]]
    check(len(diffs) == 18 and not schedule(body, bytes([child[0]^1])+child[1:], cr), "child control")
    if name not in offsets:
        offsets[name] = len(blob)
        blob.extend(src)
    off = offsets[name]
    result = compare(src, dst, rel)
    records.append(dict(start=s, end=e, target_body_sha256=sha(dst), source_offset=off,
                        source_body_sha256=sha(src), symbol=name, relocations=rel, comparison=result,
                        tail=t, child_symbol=callee, child_sha256=sha(body), target_child_sha256=sha(child),
                        child_relocations=cr, child_non_relocation_differences=diffs))
    selected.append(dict(id=ident, target="node115", component="foundation", dependency="rust-core",
                         label=f"Rows drop, {stride}-byte stride, BTreeMap tail {t:#x} (layout representative)",
                         source_kind="rustc 1.95.0 ThinLTO object, unplaced", start=s, end=e,
                         boundary_basis="Complete .text FDE, two checked jumps and one compiler-linked child",
                         target_body_sha256=sha(dst), evidence=evidence,
                         source=dict(path=str(HERE/"bodies.bin"), encoding="binary", offset=off,
                                     length=len(src), body_sha256=sha(src)),
                         relocations=dict(path=evidence, pointer=["records", len(records)-1, "relocations"])))
    print(hex(s), hex(e), stride, hex(t), off, result["raw_equal_bytes"], len(src), n, len(diffs))

check(len(records) == 16 and len(bindings) == len(set(bindings.values())) == 11, "cohort")
files = {HERE/"bodies.bin": bytes(blob), HERE/"records.json": encode(dict(target_sha256=TARGET, records=records)),
         SHARD: encode(dict(schema_version=1, windows=selected))}
index = json.loads(INDEX.read_bytes())
# A placed successor retains the full unlinked comparison under prior_candidate.
# Replaying --emit must not downgrade the active shard.
if SHARD.exists():
    active = json.loads(SHARD.read_bytes())["windows"]
    if any("prior_candidate" in w for w in active):
        check([w["prior_candidate"] for w in active] == selected, "historical comparison")
        del files[SHARD]
for path, data in files.items():
    if EMIT:
        path.write_bytes(data)
    else:
        check(path.read_bytes() == data, path)
    if path != SHARD:
        index["evidence_sha256"][str(path)] = sha(data)
if str(SHARD) not in index["shards"]:
    index["shards"].append(str(SHARD))
if EMIT:
    INDEX.write_bytes(encode(index))
else:
    check(json.loads(INDEX.read_bytes()) == index, "registration")
