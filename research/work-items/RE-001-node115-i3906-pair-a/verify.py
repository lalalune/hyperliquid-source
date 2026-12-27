# SPDX-License-Identifier: MIT
"""RE-001 #3906. From the repository root, with assertions enabled."""
import hashlib
import json
import mmap
import os
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import tempfile

import capstone

if not __debug__:
    raise RuntimeError("assertions required")
sys.path.insert(0, "tools")
from byte_progress import compare

EXPECTED_VALIDATION_LOG_EXACT = ['+ p=research/work-items/RE-001-node115-i3906-pair-a', '+ git rev-parse HEAD', 'c46f43fc0e5afb0a7209083e0039c82aabd73194', '+ uname -sm', 'Linux x86_64', '+ readelf --version', '+ head -1', 'GNU readelf (GNU Binutils) 2.47', '+ sha256sum artifacts/node/115/hl-node', 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  artifacts/node/115/hl-node', '+ python3 -B research/work-items/RE-001-node115-i3906-pair-a/verify.py', 'RE-001-node115-i3906-pair-a #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'Python 3.14.10 Capstone 5.0.7', 'rustc 1.95.0 (59807616e 2026-04-14)', 'binary: rustc', 'commit-hash: 59807616e1fa2540724bfbac14d7976d7e4a3860', 'commit-date: 2026-04-14', 'host: x86_64-unknown-linux-gnu', 'release: 1.95.0', 'LLVM version: 22.1.2', 'rustc +1.95.0 --edition=2021 --crate-type=cdylib --emit=obj -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=8 -Clto=thin -Csave-temps -Csymbol-mangling-version=v0 probe.rs', 'Two fresh builds agree on three whole Rust symbols and relocation lists.', 'Only qualified insertion in .text: 0x3900ef0', '0x3d3a190 145 / 161 raw, 145 outside fields, all equal', '0x3900ef0 369 / 377 raw, 369 outside fields, all equal', '0x3706460 261 / 285 raw, 261 outside fields, all equal', 'same-build call 0x3d3a1da -> 0x3900ef0', 'same-build call 0x390103f -> 0x3706460', 'Release slot, memcmp import and unwind PLT verified.', '161/161 placed. Rejected four masked call-byte flips. 19-byte suffix fails insert +0xb7.', 'PASS records.json c5ae8fcd3ee9d339ac0259cb95e7b019810c887c501acef007e39379ef4baa7f']

def validation_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_VALIDATION_LOG_EXACT else 'validation.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if validation_log_exact_mismatch(open(_exact_dir / 'validation.log').read().splitlines()):
    raise AssertionError('validation.log exact mismatch')


packet = Path(__file__).resolve().parent
work = Path("work/i3906-pair-a")
work.mkdir(exist_ok=True, parents=True)
os.environ["TMPDIR"] = str(work.resolve())
reader = Path("research/work-items/RE-001-node115-upper-l1map-drop-variants/build.py")
extract = runpy.run_path(str(reader))["obj_functions"]
node = Path("artifacts/node/115/hl-node")
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
sha = lambda data: hashlib.sha256(data).hexdigest()
with node.open("rb") as f:
    image = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
assert sha(image) == digest
print("RE-001-node115-i3906-pair-a #115", digest)
print("Python", sys.version.split()[0], "Capstone", capstone.__version__)
rustc = ["rustc", "+1.95.0"]
version = subprocess.check_output(rustc + ["-vV"], text=True)
assert "59807616e1fa2540724bfbac14d7976d7e4a3860" in version
print(version.strip())
flags = rustc + ("--edition=2021 --crate-type=cdylib --emit=obj -Copt-level=3 "
                 "-Coverflow-checks=yes -Ccodegen-units=8 -Clto=thin -Csave-temps "
                 "-Csymbol-mangling-version=v0 probe.rs").split()
print(" ".join(flags))

# Pinned ELF section coordinates from readelf -SW. Verify against section headers.
sh = struct.unpack_from("<Q", image, 40)[0]
def section(index):
    return struct.unpack_from("<QQQ", image, sh + index * 64 + 16)

hdr, _, _ = section(13)
base, offset, size = section(15)
assert section(13) == (0xb9ea40, 0xb9ea40, 0x108494)
assert section(14) == (0xca6ed8, 0xca6ed8, 0x77137c)
assert (base, offset, size) == (0x1419300, 0x1418300, 0x4fd7700)
delta = base - offset
assert image[hdr:hdr+4] == bytes.fromhex("011b033b")
i32 = lambda pos: struct.unpack_from("<i", image, pos)[0]
cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
frames = {}
def decode(start, stop):
    lo, hi = 0, i32(hdr + 8)
    while lo < hi:
        m = (lo + hi) // 2
        if hdr + i32(hdr + 12 + 8*m) < start:
            lo = m + 1
        else:
            hi = m
    index = hdr + 12 + 8*lo
    assert hdr + i32(index) == start
    p = hdr + i32(index+4)
    cie = p + 4 - i32(p+4)
    assert 0xca6ed8 <= cie < p < 0x1418254
    assert i32(cie+4) == 0
    # The two CIEs use R = 0x1b (signed 4-byte PC-relative).
    c = image[cie:cie+4+i32(cie)]
    assert c[8:16] == b"\x01zR\0\x01\x78\x10\x01" and c[16] == 27 or (
        c[8:14] == b"\x01zPLR\0" and c[24] == 27)
    assert p + 8 + i32(p+8) == start and start+i32(p+12) == stop
    assert base <= start < stop <= base+size
    body = image[start-delta:stop-delta]
    ops = {i.address: i for i in cs.disasm(body, start)}
    assert sum(i.size for i in ops.values()) == len(body)
    for i in ops.values():
        if i.mnemonic.startswith("j") and i.op_str.startswith("0x"):
            assert int(i.op_str, 16) in ops
    frames[hex(start)] = dict(end=hex(stop), file_offset=hex(start-delta), sha256=sha(body),
                              fde=hex(p), fde_hex=image[p:p+4+i32(p)].hex(), cie_hex=c.hex())
    return body, ops

def listing(ops):
    return [f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip() for i in ops]

fold, insert, vacant = 0x3d3a190, 0x3900ef0, 0x3706460
targets = {s: decode(s, e) for s, e in [(fold, 0x3d3a231), (insert, 0x3901069), (vacant, 0x370657d)]}
_, parent = decode(0x44dcd90, 0x44dcf71)
_, collector = decode(0x457c740, 0x457c918)
for ops, site, dest in [(parent, 0x44dcef1, 0x457c740), (collector, 0x457c85b, fold)]:
    assert (ops[site].mnemonic, ops[site].op_str) == ("call", hex(dest))
source = (packet/"probe.rs").read_text()

def build(code):
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        d = Path(tmp)
        (d / "probe.rs").write_text(code)
        subprocess.run(flags, cwd=d, check=True)
        funcs = {}
        for obj in sorted(d.glob("probe.probe.*.rcgu.o")):
            for name, pair in extract(obj, ".").items():
                assert name not in funcs
                funcs[name] = pair
        wrapper, refs = funcs["fold"]
        assert wrapper == b"\xe9" + bytes(4) and len(refs) == 1
        chain = {}
        name = refs[0]["symbol"]
        for va, marker in [(fold, "8IntoIter"), (insert, "6insert"), (vacant, "12insert_entry")]:
            body, rel = funcs[name]
            assert marker in name and "4Rank" in name
            chain[va] = name, body, rel
            if va != vacant:
                edge, = [r for r in rel if r["kind"] == 4 and r["symbol"] in funcs]
                assert body[edge["offset"]-1] == 0xe8
                name = edge["symbol"]
        return chain

chain = build(source)
assert chain == build(source)
bad = build(source.replace("[u8; 20]", "[u8; 19]"))
print("Two fresh builds agree on three whole Rust symbols and relocation lists.")

# Find the callee independently. Any qualified match must contain this entire
# prefix, since the first relocation is later than byte 63.
def find(raw, rel):
    assert min(r["offset"] for r in rel) >= 64
    pos, hits = offset, []
    while (pos := image.find(raw[:64], pos, offset+size)) != -1:
        end = pos + len(raw)
        if end <= offset+size and compare(raw, image[pos:end], rel)["relocation_qualified"]:
            hits.append(pos+delta)
        pos += 1
    return hits

assert find(*chain[insert][1:]) == [insert]
assert insert not in find(*bad[insert][1:])
print("Only qualified insertion in .text:", hex(insert))
records = {}
for va, (name, raw, rel) in chain.items():
    target, ops = targets[va]
    result = compare(raw, target, rel)
    assert result["relocation_qualified"]
    operands = []
    for r in rel:
        off = r["offset"]
        assert r["addend"] == -4 and r["width"] == 4 and raw[off:off+4] == bytes(4)
        ins, = [i for i in ops.values() if i.address+i.size == va+off+4]
        assert ins.mnemonic in ("call", "lea")
        dest = va+off+4+i32(va+off-delta)
        operands.append(hex(dest))
    records[hex(va)] = dict(symbol=name, raw_hex=raw.hex(), target_hex=target.hex(),
                            relocations=rel, observed_destinations=operands, comparison=result,
                            instructions=listing(ops.values()))
    print(hex(va), result["raw_equal_bytes"], "/", len(raw), "raw,",
          result["non_relocation_bytes"], "outside fields, all equal")
assert records[hex(fold)]["observed_destinations"] == ["0x3900ef0","0x64df4a0","0x64df4a0","0x63f0a50"]
assert records[hex(insert)]["observed_destinations"] == ["0x64dfb50", "0x3706460"]
for a, b, off in [(fold, insert, 75), (insert, vacant, 336)]:
    name, raw, rel = chain[a]
    row, = [r for r in rel if r["offset"] == off]
    assert row["kind"] == 4 and row["symbol"] == chain[b][0]
    assert targets[a][1][a+off-1].op_str == hex(b)
    assert struct.pack("<i", b-4-(a+off)) == targets[a][0][off:off+4]
    print("same-build call", hex(a+off-1), "->", hex(b))

# The collector supplies the same release slot and unwind destination.
assert collector[0x457c7e8].bytes[:3] == bytes.fromhex("4c8b2d")
release = 0x457c7ef + i32(0x457c7eb-delta)
resume = int(collector[0x457c90d].op_str, 16)
assert (release, resume) == (0x64df4a0, 0x63f0a50)
_, raw, rel = chain[fold]
placed = bytearray(raw)
assignments = {chain[insert][0]:insert, "_rjem_sdallocx":release, "_Unwind_Resume":resume}
for r in rel:
    p = r["offset"]
    struct.pack_into("<i", placed, p, assignments[r["symbol"]]-4-(fold+p))
assert placed == targets[fold][0]
assert image[resume-delta:resume-delta+2] == bytes.fromhex("ff25")
assert resume+6+i32(resume+2-delta) == 0x64ee178
wanted = {"00000000064df4a0": "635de30", "00000000064dfb50": "memcmp@GLIBC_2.2.5",
          "00000000064ee178": "_Unwind_Resume@GCC_3.0"}
with subprocess.Popen(["readelf", "-rW", node], stdout=subprocess.PIPE, text=True) as proc:
    dynamic = {line[:16]: line.split() for line in proc.stdout if line[:16] in wanted}
    assert proc.wait() == 0
assert all(token in dynamic[key] for key, token in wanted.items())
assert dynamic["00000000064df4a0"][2] == "R_X86_64_RELATIVE"
print("Release slot, memcmp import and unwind PLT verified.")
assert bad[fold][1] == raw
control = compare(bad[insert][1], targets[insert][0], bad[insert][2])
assert control["non_relocation_difference_offsets"] == [183]
for k in range(75, 79):
    corrupt = bytearray(placed)
    corrupt[k] ^= 1
    assert compare(raw, corrupt, rel)["relocation_qualified"]
    assert fold+79+struct.unpack_from("<i", corrupt, 75)[0] != insert
print("161/161 placed. Rejected four masked call-byte flips. 19-byte suffix fails insert +0xb7.")
prior = Path("research/work-items/RE-011-i3922-evm-rpc-server-macro/records.json")
old = json.loads(prior.read_bytes())["records"][103]
assert old["start"] == fold and old["target_body_sha256"] == sha(placed)
edge = old["relocations"][0]
assert edge["target"] == insert and edge["result"] == "differs" and "hashbrown" in edge["symbol"]
out = dict(target_sha256=digest, compiler=flags, builds=2, frames=frames, records=records,
           dynamic=dynamic, qualified_insert_hits=[hex(insert)], rejected_call_offsets=list(range(75, 79)),
           totals=dict(windows=3, raw_equal=0, qualified_only=3, unmatched=0,
                       bytes=sum(len(row[1]) for row in chain.values()),
                       raw_bytes=sum(row["comparison"]["raw_equal_bytes"] for row in records.values())),
           inputs={str(p):sha(p.read_bytes()) for p in [reader, prior, Path("tools/byte_progress.py")]},
           source_sha256=sha(source.encode()), previous_edge=edge, placed_fold_hex=placed.hex(),
           caller=listing([parent[0x44dcef1], *collector.values()]),
           suffix19=dict(fold_hex=bad[fold][1].hex(), insert_hex=bad[insert][1].hex(),
                         insert_relocations=bad[insert][2], comparison=control))
data = (json.dumps(out, indent=2)+"\n").encode()
if sys.argv[1:] == ["--emit"]:
    (packet/"records.json").write_bytes(data)
else:
    assert not sys.argv[1:] and data == (packet/"records.json").read_bytes()
print("PASS records.json", sha(data))
