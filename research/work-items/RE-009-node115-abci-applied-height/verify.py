"""RE-009 #3923. Compare the block worker's periodic warning. No execution."""
import argparse
import json
import os
from pathlib import Path
import re
import runpy
import struct
import subprocess
import tempfile

import capstone

if not __debug__:
    raise SystemExit("assertions required")
HERE = Path(__file__).resolve().parent
ITEMS = Path("research/work-items")
BASE = Path("src/node115-base")
prior = runpy.run_path(str(ITEMS/"RE-009-node115-abci-round-return/verify.py"))
d = prior["d"]
START = 0x22ed900
CARGO = ["cargo", "+1.95.0", "build", "--manifest-path", str(BASE/"Cargo.toml"),
         "--release", "-p", "chrono", "--offline", "--locked", "-j", "4"]
FLAGS = ["rustc", "+1.95.0", "--edition=2024", "--crate-type=cdylib", "-O", "-Clto=thin",
         "-Csave-temps", "-Coverflow-checks=yes", "-Awarnings", "-Ccodegen-units=4",
         "-Cllvm-args=-import-instr-limit=100", "-Cllvm-args=-inline-threshold=210"]
# Expected object role, target instruction offset and destination (GOT slot for kind 9).
FREE = 0x64df4a0
EDGES = [
    ("4find", 0xea, 0x45547e0), ("stage", 0x147, 0x64e4f40),
    ("lookup", 0x2bf, 0x64e4f48), ("Error", 0x2d3, 0x2308120),
    ("4next", 0x333, 0x23856c0), ("5debit", 0x395, 0x2a8aa70),
    ("BTreeMap", 0x3f9, 0x392e6b0), ("sdallocx", 0x42b, FREE),
    ("sdallocx", 0x466, FREE), ("dying_next", 0x4f6, 0x3912af0),
    ("7produce", 0x50b, 0x2c71eb0), ("Utc3now", 0x551, 0x64e0990),
    ("anon.", 0x58c, 0x5eadb2), ("LABEL", 0x5bf, 0x64f01a8),
    ("LABEL", 0x5cd, 0x64f0198), ("7Display", 0x5e9, 0x64e0a98),
    ("anon.", 0x5f5, 0x4308c2), ("DelayedFormat", 0x61e, 0x2e41fb0),
    ("$RF$T", 0x637, 0x24a7c50), ("LimitedDisplay", 0x650, 0x2600610),
    ("anon.", 0x65c, 0x43460d), ("__print", 0x668, 0x64e0ae8),
    ("sdallocx", 0x685, FREE), ("ARGS", 0x68b, 0x64f01d8),
    ("ARGS", 0x6ed, 0x64f01c0), ("ARGS", 0x706, 0x64f01d8),
    ("rel.ro", 0x70d, 0x63fe250), ("rel.ro", 0x714, 0x63fe278),
    ("Once4call", 0x728, 0x64df9f0), ("LABEL", 0x733, 0x64f0190),
    ("LABEL", 0x749, 0x64f01a8), ("rel.ro", 0x750, 0x63fe250),
    ("rel.ro", 0x757, 0x63fe278), ("Once4call", 0x768, 0x64df9f0),
    ("sdallocx", 0x791, FREE), ("Round", 0x7a5, 0x230c150),
    ("Error", 0x7d1, 0x2308120), ("Map", 0x7e9, 0x2301f80),
    ("Map", 0x818, 0x2303d10), ("Map", 0x83a, 0x2301f80),
    ("_Unwind_Resume", 0x842, 0x63f0a50), ("panic_in_cleanup", 0x847, 0x64df4c0)]
SLOTS = {0x64e4f40: 0x3c3f780, 0x64e4f48: 0x3c3f5a0, FREE: 0x635de30,
         0x64e0990: 0x1629690, 0x64e0a98: 0x1689420, 0x64e0ae8: 0x5c9b830,
         0x64df9f0: 0x5c87d50, 0x64df4c0: 0x1680cab, 0x63fe270: 0x155fd80,
         0x64f0190: 0x15689d0, 0x64f01c0: 0x1568de0}
TEXT = {0x5eadb2: b"%Y-%m-%dT%H:%M:%S%.3fZ", 0x4308c2: b"\x0eapplied block \xc0\0",
        0x43460d: b"\xc0\x0a WARN >>> \xc0\x04 @@ \xc0\x02\n\n\0"}


def build(src, deps):
    lib, = deps.glob("libchrono-*.rlib")
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        root = Path(tmp)
        (root/"probe.rs").write_text(src)
        subprocess.run([*FLAGS, "-Ldependency="+str(deps), "--extern", "chrono="+str(lib),
                        "probe.rs"], cwd=root, check=True)
        units = [d.Object(f.read_bytes()) for f in root.glob("probe.probe*.rcgu.o")]
    (o, idx, off, size), = [(o, i, a, n) for o in units for name, i, a, n in o.functions
                            if name == "step"]
    sect = o.sections[idx]["name"]
    body = o.data[sect]
    assert sect == ".text.step" and off == 0 and size == len(body)
    fields, data = [], {}
    for pos, info, add in struct.iter_unpack("<QQq", o.data[".rela"+sect]):
        name, i, value, _ = o.symbols[info >> 32]
        assert body[pos:pos+4] == bytes(4)
        fields.append((pos, info & 0xffffffff, name, add))
        if i and "anon." in name and "rel.ro" not in name:
            start = value + add + 4
            data[pos] = o.data[o.sections[i]["name"]][start:start+32]
    return body, fields, data, o.data[".gcc_except_table.step"]


def check_fields(native, obj, fields):
    a, b = d.decode(native, START), d.decode(obj, 0)
    by_end = {x.address+x.size-4: x for x in b.values()}
    records = []
    for (name, offset, dest), (pos, kind, sym, add) in zip(EDGES, fields, strict=True):
        n, s = a[START+offset], by_end[pos]
        expected = 4 if n.bytes[0] == 0xe8 else (9 if dest in SLOTS and dest < 0x64f0000 else 2)
        assert name in sym and n.mnemonic == s.mnemonic and kind == expected, (name, sym, kind)
        assert n.address+n.size+struct.unpack("<i", n.bytes[-4:])[0] == dest
        assert add == (dest - 0x64f0190 - 4 if name == "LABEL" else
                       dest - 0x64f01c0 - 4 if name == "ARGS" else -4)
        records.append([hex(n.address), n.bytes.hex(), hex(dest), hex(s.address), pos, kind, sym, add])
    return records


def compare(native, obj, records):
    # Instruction comparison. Resolve branches by paired instruction addresses.
    # During the call to now the temporary overlaps the later argument array.
    stack = {0x158: 0x178, 0x164: 0x10, 0x168: 0x14, 0x1b8: 0x1a8,
             0x190: 0x180, 0x198: 0x188}
    stack.update({k: k-16 for k in range(0xc0, 0x110, 4)})
    stack.update({k: k-8 for k in range(0x70, 0xb1, 8)})
    pairs = []
    for lo, hi, x, y in [(0x50b, 0x676, 0x500, 0x674), (0x67b, 0x6d6, 0x688, 0x6e6),
                          (0x6ed, 0x773, 0x6fd, 0x783)]:
        pairs.extend(zip(d.decode(native[lo:hi], START+lo).values(),
                         d.decode(obj[x:y], x).values(), strict=True))
    mapping = {s.address: n.address for n, s in pairs}
    linked = {int(row[3], 16): int(row[0], 16) for row in records}
    rows = []
    for n, s in pairs:
        assert n.mnemonic == s.mnemonic
        left, right = n.op_str, s.op_str
        if s.address in linked:
            assert linked[s.address] == n.address
            assert n.bytes[:-4] == s.bytes[:-4]
        elif s.mnemonic.startswith("j"):
            assert mapping[int(right, 16)] == int(left, 16)
        else:
            def replace(m):
                slot = int(m.group(1), 16)
                return "[rsp + "+hex(stack.get(slot, slot))+"]"
            assert left == re.sub(r"\[rsp \+ (0x[0-9a-f]+)\]", replace, right), (left, right)
        rows.append([hex(n.address), hex(s.address), n.mnemonic, left, right])
    return rows


def unwind(node, obj, lsda, records, *, split=False):
    target = prior["call_sites"](node)
    assert lsda[:5] == bytes.fromhex("ff9b4d0148")
    it = iter(lsda[5:77])

    def number():
        result = 0
        for bit in range(0, 35, 7):
            b = next(it)
            result |= (b & 127) << bit
            if b < 128:
                return result
        raise ValueError("long ULEB")

    rows = []
    for _ in target["rows"]:
        a, size, landing, action = (number() for _ in range(4))
        rows.append([a, a+size, landing, action])
    assert next(it, None) is None and rows[-1][1] == len(obj)
    sites = []
    for index, (left, right) in enumerate(zip(target["rows"], rows, strict=True)):
        a, b, pad, action = left
        x, y, label, kind = right
        assert kind == action and bool(pad) == bool(label)
        nsites = [i for i, r in enumerate(records) if a <= int(r[0], 16) < b and
                  r[5] in (4, 9) and r[1].startswith(("e8", "ff15"))]
        ssites = [i for i, r in enumerate(records) if x <= int(r[3], 16) < y and
                  r[5] in (4, 9) and obj[int(r[3], 16):][:1] in (b"\xe8", b"\xff")]
        assert nsites == ssites, (index, nsites, ssites)
        sites.append(nsites)
    if split:
        assert [rows[i][2] for i in (3, 5)] == [0x7b2, 0x7b7]
    else:
        assert rows[3][2] == rows[5][2] == 0x7be
    assert [target["rows"][i][2]-START for i in (3, 5)] == [0x7ac, 0x7b1]
    assert [r[2] for r in rows[6:10]] == ([0x79e, 0x777] if split else [0x7aa, 0x783])*2
    print("LSDA rows", len(rows), "paired call sites in rows", sum(map(len, sites)))
    return dict(native=target, object_rows=rows, call_indices=sites)


def stable_names(raw):
    # Only compiler disambiguators can vary between checkout paths. Keep
    # distinct identities distinct, including repeated references.
    ids = {}
    pattern = r'(17h)[0-9a-f]{16}(?=E")|(anon\.)[0-9a-f]{32}(?=\.)|(\.llvm\.)[0-9]+(?=")'

    def index(m):
        prefix = m[1] or m[2] or m[3]
        return prefix + str(ids.setdefault(m[0], len(ids)))

    return re.sub(pattern, index, raw)


def main(args, temp):
    node = d.read_target(args.target.read_bytes())
    print("RE-009 #3923 node #115", d.SHA, "Capstone", capstone.__version__)
    print(subprocess.check_output(["rustc", "+1.95.0", "-Vv"], text=True).strip())
    assert node.exact_fde(START) == (START, START+2125)
    def read(a, n):
        p = node.offset(a)
        return node.blob[p:p+n]
    native = read(START, 2125)
    assert all(node.relative()[a] == b for a, b in SLOTS.items())
    prefix = ITEMS/"RE-009-node115-abci-executed-rows/probe/types.rs"
    writer = BASE/"src/limited_display.rs"
    src = (prefix.read_text().split("pub type Slot")[0] + (HERE/"worker.rs").read_text() +
           "mod limited {\n"+writer.read_text()+"\n}")
    print("CARGO_PROFILE_RELEASE_LTO=thin CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true",
          *CARGO, "--target-dir <temp>")
    subprocess.run([*CARGO, "--target-dir", str(temp)], check=True,
                   env=dict(os.environ, CARGO_PROFILE_RELEASE_LTO="thin",
                            CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS="true"))
    deps = temp/"release/deps"
    print(*FLAGS, "-Ldependency=<deps> --extern chrono=<rlib> probe.rs")
    obj, fields, data, lsda = build(src, deps)
    print("worker", len(obj), "vs", len(native), "fields", len(fields), flush=True)
    assert len(obj) == 2143
    records = check_fields(native, obj, fields)
    pads = unwind(node, obj, lsda, records)
    rows = compare(native, obj, records)
    assert native[0x11:0x18] == obj[0x11:0x18] == bytes.fromhex("8954244c4989fc")
    assert native[0x503:0x50b] == bytes.fromhex("488d7c24684c89f6")
    assert obj[0x4f3:0x4f8] == bytes.fromhex("488d7c2470") and obj[0x4fd:0x500] == native[0x508:0x50b]
    assert native[0x365:0x368] == bytes.fromhex("41ffd4") and obj[0x379:0x37b] == bytes.fromhex("ffd5")
    assert len(rows) == 93
    print("paired instructions", len(rows))
    # The same source slot holds the Once callback pointer only after
    # the delayed formatter is dropped. Cold return follows the fast edge.
    for label, lo in (("guard", 0x5c7), ("height", 0x520), ("flag", 0x547),
                      ("message slot", 0x60c), ("resume", 0x76f)):
        bad = bytearray(native)
        bad[lo] ^= 1
        try:
            compare(bad, obj, records)
        except (AssertionError, ValueError, KeyError):
            continue
        raise ValueError(label)
    print("five control-flow, arithmetic and stack changes rejected")
    for a, b in TEXT.items():
        pos, = [r[4] for r in records if int(r[2], 16) == a]
        assert data[pos][:len(b)] == b == read(a, len(b))
    assert (obj, fields, data, lsda) == build(src, deps)
    print("two builds identical, all three template byte strings agree")
    # Check divisibility over full-width residues, including wraparound products.
    mask = 2**64-1
    inv, bound = 0x8f5c28f5c28f5c29, 0x28f5c28f5c28f5c
    assert inv*25 & mask == 1 and bound == mask//100
    for v in (native, obj):
        assert b"\x48\xb9"+struct.pack("<Q", inv)+bytes.fromhex("480fafc848c1c90248b8")+struct.pack("<Q", bound) in v
    cases = sorted({base+i for base in (0, 2**31, 2**32, 2**63, 2**64-301) for i in range(301)})
    for h in cases:
        product = (h*inv) & mask
        assert ((((product >> 2) | (product << 62)) & mask) <= bound) == (h % 100 == 0)
    print("height cases", len(cases))
    assert native[0x676:0x67b].hex() == "4885f67e10"
    assert obj[0x674:0x688].hex() == "48b800000000000000804839c674154885f67410"
    # The signed test agrees only over legal capacities and the None niche.
    for cap in (0, 1, 2, 2**63-1, 2**63, 2**63+1, mask):
        signed, = struct.unpack("<q", struct.pack("<Q", cap))
        assert ((cap not in (0, 2**63)) == (signed > 0)) == (cap <= 2**63)
    print("capacity tests agree on 5 valid cases and diverge on 2 invalid words")
    negative, *_ = build(src.replace("h % 100", "h % 101"), deps)
    assert struct.pack("<Q", inv) not in negative
    print("101-height control", len(negative), "no inverse of 25")
    for r in records:
        bad = bytearray(native)
        bad[int(r[0], 16)-START+len(bytes.fromhex(r[1]))-1] ^= 1
        try:
            check_fields(bad, obj, fields)
        except (AssertionError, ValueError):
            continue
        raise ValueError(r)
    print("rejected destination mutations", len(records))
    report = dict(unwind=pads, target=d.SHA, va=hex(START), end=hex(START+2125),
                  native_sha256=d.digest(native), object_hex=obj.hex(), object_lsda=lsda.hex(),
                  native_diagnostic=native[0x503:0x773].hex(), source_sha256=d.digest(src.encode()),
                  inputs={str(f): d.digest(f.read_bytes()) for f in
                          (prefix, writer, BASE/"Cargo.toml", BASE/"Cargo.lock")},
                  templates={hex(a): b.hex() for a,b in TEXT.items()},
                  slots={hex(a): hex(b) for a,b in SLOTS.items()}, fields=records, pairs=rows,
                  control_hex=negative.hex())
    path = HERE/"compiled.json"
    raw = json.dumps(report, indent=2)+"\n"
    if args.write:
        path.write_text(raw)
    assert stable_names(path.read_text()) == stable_names(raw)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--target", required=True, type=Path)
    parser.add_argument("--write", action="store_true")
    with tempfile.TemporaryDirectory(dir="work") as folder:
        main(parser.parse_args(), Path(folder).resolve())
