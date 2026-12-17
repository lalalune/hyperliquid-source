"""Rebuild the peer rejection formatter and resolve both tag tables and the pad call."""
import json
from pathlib import Path
import runpy
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from bole_rate115 import SHA256, load_image
from byte_progress import compare, digest, require

Build = runpy.run_path(str(HERE.parent / "RE-001-node115-foundation-map-call-bindings/verify.py"))["Build"]
START, END = 0x5aabaf0, 0x5aabb18
PAD = "_RNvMsa_NtCsgEmfK2I1SDS_4core3fmtNtB5_9Formatter3pad"


def rebuild(out):
    out.mkdir(parents=True, exist_ok=True)
    source = (ROOT / "src/node-runtime/src/connections.rs").read_text()
    start = source.index("/// The three admission rejection")
    fragment = "use core::fmt;\n" + source[start:source.index("/// Exact diagnostic reasons", start)]
    (out / "peer.rs").write_text(fragment)
    rustc = ["rustc", "+1.95.0", "--edition=2024", "-Copt-level=3", "-Coverflow-checks=yes"]
    subprocess.run([*rustc, "--crate-type=lib", "--emit=obj", "peer.rs"], cwd=out, check=True)
    tests = (ROOT / "src/node-runtime/tests/connection_limits.rs").read_text()
    both = source[start:source.index("/// The caller supplies", start)]
    check = tests[tests.index("#[test]\nfn rejection_tags_select_exact_diagnostics()"):]
    (out / "check.rs").write_text("use core::fmt;\n" + both + check[:check.index("\n}") + 2] + "\n")
    subprocess.run([*rustc, "--test", "check.rs"], cwd=out, check=True)
    subprocess.run(["./check"], cwd=out, check=True)
    obj = Build((out / "peer.o").read_bytes())
    name, = [s for s in obj.functions if "PeerRejectReason" in s and "Display" in s]
    body, relocs = obj.functions[name]
    section = ".text." + name
    operands = list(obj.operands(section))
    require([(p, k, a) for p, k, a, _ in operands] == [(9, 2, -4), (20, 2, -4), (36, 9, -4)],
            "unexpected code relocations")
    (_, lengths, v), (_, offsets, w), callee = [sym for _, _, _, sym in operands]
    require(v == w == 0 and callee == (PAD, "", 0), "table offsets or pad symbol")
    sizes = struct.unpack("<3Q", obj.data[lengths])
    strings = []
    for i, (p, k, a, (_, target, value)) in enumerate(obj.operands(offsets)):
        require((p, k, a) == (4*i, 2, 4*i) and value == 0, "literal table relocation")
        strings.append(obj.data[target])
    require(tuple(map(len, strings)) == sizes, "literal lengths")
    return fragment, name, body, relocs, strings


def verify(out):
    fragment, symbol, body, relocs, strings = rebuild(out)
    im = load_image()
    require(im.exact_fde(START) == (START, END), "formatter FDE")
    require(im.exact_fde(0x167fa70) == (0x167fa70, 0x167fe99), "pad FDE")
    slots = im.relative()

    def read(va, n):
        pos = im.offset(va)
        return im.blob[pos:pos+n]

    target = read(START, END - START)
    require(slots[0x64df720] == 0x167fa70 and digest(read(0x167fa70, 1065)) ==
            "6e5c443fec1c623515213c1faa9263a6b69cec8245df984221aceffd3bd7376a", "pad binding")
    sizes = read(0x93c688, 24)
    offsets = read(0x93c6a0, 12)
    literals = []
    for i, (n, d) in enumerate(zip(struct.unpack("<3Q", sizes), struct.unpack("<3i", offsets))):
        literal = read(0x93c6a0 + d, n)
        require(literal == read(slots[0x644b090 + 8*i], n), "admission tag order")
        literals.append(literal)
    require(sizes == read(0x606f30, 24), "admission lengths")

    def check(code, words):
        result = compare(body, code, relocs)
        require(result["relocation_qualified"], "instruction mismatch")
        linked = [START + p + 4 + struct.unpack_from("<i", code, p)[0] for p in (9, 20, 36)]
        require(linked == [0x93c688, 0x93c6a0, 0x64df720], "destination mismatch")
        require(strings == words, "tag mismatch")
        return result

    result = check(target, literals)
    controls = []
    for i in (0, 9, 20, 36, 40, 41, 42):
        code, words = bytearray(target), literals.copy()
        if i < 40:
            code[i] ^= 1
        else:
            words[i-40] = literals[(i-39) % 3]
        try:
            check(code, words)
        except ValueError:
            controls.append(f"byte +{i}" if i < 40 else f"tag {i-40}")
        else:
            raise ValueError("mutation survived")
    row = dict(start=START, end=END, source_offset=0, source_body_sha256=digest(body),
               target_body_sha256=digest(target), target_hex=target.hex(), symbol=symbol,
               relocations=relocs, comparison=result, lengths_hex=sizes.hex(), offsets_hex=offsets.hex(),
               literals=[word.decode() for word in strings], pad_slot="0x64df720", pad="0x167fa70")
    doc = dict(target_sha256=SHA256, fragment_sha256=digest(fragment.encode()), records=[row],
               controls_rejected=controls)
    files = {"records.json": json.dumps(doc, indent=2) + "\n", "rebuilt.hex": body.hex() + "\n"}
    for name, text in files.items():
        (out / name).write_text(text)
        require((HERE / name).read_text() == text, f"{name} differs")
    print(f"node115 {SHA256} peer rejection Display {result}, controls rejected {controls}")


if __name__ == "__main__":
    verify(Path(sys.argv[1]).resolve())
