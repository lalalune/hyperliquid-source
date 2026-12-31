"""Follow all seven signer consumers. Retain the failed full-body comparisons."""
import argparse
import json
from pathlib import Path
import subprocess
from edges import HERE, ROOT, Target, compare, extract, operands, require, sha
from dispatch import extract as vote_object

PREV = HERE / "inputs" / "RE-009-node115-abci-maintenance-identity"
VOTES = HERE / "inputs" / "RE-009-node115-abci-vote-identity"
CALLS = {
    0x27606d0: ("live", "l1"), 0x2760bc0: ("live", "abci"),
    0x5afa7f0: ("replay", "l1"), 0x5afadd0: ("replay", "abci"),
}


def build(out):
    # Recreate the earlier layouts, preserving the original negative evidence.
    deps = out / "release/deps"
    jem, = deps.glob("libtikv_jemallocator-*.rlib")
    boundary = (PREV / "tracker_boundary.rs").read_text()
    boundary = boundary.replace("clock: [u64; 2]", "clock: [u32; 3]")
    require(boundary.count("pub type Sig = [u8; 65];") == 1, "old signature field")
    boundary = boundary.replace("pub type Sig = [u8; 65];", "pub type Sig = Address;")
    (out / "address.rs").write_text(boundary)
    src = (PREV / "tracker.rs").read_text()
    base = ROOT / "src/node115-base/src/l1_map.rs"
    src = (src[:src.index("#[allow(dead_code)]")] +
           f'#[allow(dead_code)]\n#[path = "{base}"]\nmod l1_map;\n' +
           "type Old = (l1_map::L1Map<Digest, Block>, l1_map::L1Map<Address, Block>, Digest);\n" +
           src[src.index("type Members"):src.index("#[cfg(replay)]")] +
           (VOTES / "transition.rs").read_text() +
           src[src.index("#[inline(never)]\npub fn record"):])
    src = src.replace("fn main() {", """fn main() {
    black_box(schedule as *const ());
    black_box(prune as *const ());""")
    (out / "record.rs").write_text(src)
    cmd = ["rustc", "+1.95.0", "--edition=2024", "-Copt-level=3", "-Coverflow-checks=yes"]
    for source, name in [(out / "address.rs", "address"), (HERE / "chain.rs", "chain")]:
        subprocess.run([*cmd, "-Ccodegen-units=1", "-Clto=off", "--crate-type=rlib",
                        "--crate-name", "bridge", "-Cembed-bitcode=yes", source,
                        "-o", out / f"lib{name}.rlib"], check=True, cwd=ROOT)

    def compile_one(name, bridge, source, *flags):
        folder = out / name
        folder.mkdir(exist_ok=True)
        for obj in folder.glob("boundary.boundary.*.rcgu.o"):
            obj.unlink()
        subprocess.run([*cmd, "--extern", f"bridge={out}/lib{bridge}.rlib", "--crate-name",
                        "boundary", "-Csave-temps", "-Clto=thin", "--out-dir", folder,
                        source, *flags], check=True, cwd=ROOT)

    compile_one("lookups", "chain", HERE / "signers.rs", "-Ccodegen-units=1", "--emit=obj")
    for mode, kind in CALLS.values():
        compile_one(f"address-{mode}-{kind}", "address", out / "record.rs",
                    "-L", f"dependency={deps}", "--extern", f"tikv_jemallocator={jem}",
                    "--cfg", mode, "--cfg", kind, "-Ccodegen-units=3",
                    "-Cllvm-args=-import-instr-limit=160")


def trace(t, start, body):
    insns = t.disassemble(start, body)
    code = [f"{i.mnemonic} {i.op_str}" for i in insns]
    ex = operands(insns, start, start+len(body))
    sites = {i.address: dest for i, dest in ex.values() if i.mnemonic == "call"}
    evidence = {}

    def save(i, n):
        for j in range(i, i+n):
            evidence[hex(insns[j].address)] = code[j]

    if start in (0x3c3a3f0, 0x3c3d240, 0x36ca5b0):
        save(code.index("mov r14, rdx"), 1)
        for offset in ((0x20, 0x40) if start == 0x36ca5b0 else (0x3c, 0x54)):
            pattern = [f"movdqu xmm0, xmmword ptr [rdx + {offset:#x}]",
                       "movdqu xmm1, xmmword ptr [r14]", "pcmpeqb xmm1, xmm0",
                       f"movd xmm0, dword ptr [rdx + {offset+16:#x}]",
                       "movd xmm2, dword ptr [r14 + 0x10]", "pcmpeqb xmm2, xmm0",
                       "pand xmm2, xmm1"]
            pos = code.index(pattern[0])
            require(code[pos:pos+7] == pattern, hex(start))
            reg = "ecx" if offset < 0x40 else "edi"
            require(code[pos+7] == f"pmovmskb {reg}, xmm2", hex(start))
            test = code.index(f"cmp {reg}, 0xffff", pos+8, pos+11)
            save(pos, test+2-pos)
    elif start in CALLS:
        reg = "rbp" if CALLS[start][0] == "live" else "r13"
        save(code.index(f"mov {reg}, rdx"), 1)
        save(code.index(f"add {reg}, 0x30"), 1)
        found = []
        for n, ins in enumerate(insns):
            slot = sites.get(ins.address)
            if slot in (0x64e6470, 0x64e4f18, 0x64e6478):
                require(code[n-1] == f"mov rdx, {reg}", hex(start))
                save(n-1, 2)
                found.append(t.relative[slot])
        require(found == [0x3c3a3f0, 0x3c3d240, 0x36ca5b0], found)
    else:
        n, = (n for n, ins in enumerate(insns) if sites.get(ins.address) == 0x64e4f18)
        live = start == 0x22ec9b0
        offset = 0x18f8 if start == 0x54851a0 else 0xd88
        require(code[n-3] == f"lea rsi, [{'r13' if live else 'rax'} + {offset:#x}]", hex(start))
        require(code[n+1:n+3] == (["cmp byte ptr [rsp + 0x20], 0", "je 0x22eceb9"] if live
                                  else ["mov ax, 0x36", "cmp byte ptr [rsp + 0x30], 1"]), hex(start))
        save(n-3, 7)
    return dict(start=start, end=start+len(body), digest=sha(body), observations=evidence)


def audit(out, write):
    t = Target()
    print("node #115", sha(t.data))
    starts = [*CALLS, 0x22ec9b0, 0x54848e0, 0x54851a0, 0x3c3a3f0, 0x3c3d240, 0x36ca5b0]
    paths = [trace(t, a, t.body(a)) for a in starts]
    corrupt = bytearray(t.body(0x3c3d240))
    corrupt[0x3c3d3e4 - 0x3c3d240 + 5] ^= 1
    try:
        trace(t, 0x3c3d240, corrupt)
    except ValueError:
        print("Rejected changed signer comparison.")
    else:
        raise AssertionError("signer mutation accepted")
    prior = json.loads((VOTES / "transition.json").read_text())
    before = (VOTES / "transition.bin").read_bytes()
    raw = bytearray()
    rows = []
    for start, tok in [(0x3c3d240, "6lookup17h"), (0x3c3a3f0, "10privileged17h"),
                       (0x37c8560, "4step17h"), *[(a, "6record17h") for a in CALLS]]:
        native = t.body(start)
        if start in CALLS:
            mode, kind = CALLS[start]
            _, name, body, fields = vote_object(out / f"address-{mode}-{kind}", tok)
            old, = (r for r in prior["comparisons"] if r["start"] == start)
            off = old["source_offset"]
            require(body == before[off:off+old["source_length"]], hex(start))
            source = dict(path="RE-009-node115-abci-vote-identity/transition.bin", offset=off)
        else:
            _, name, body, fields = extract(out / "lookups", tok)
            source = dict(path="lookups.bin", offset=len(raw))
            raw.extend(body)
        relocs = [r for r, _ in fields]
        comparison = None
        if len(native) == len(body):
            comparison = compare(body, native, relocs)
            require(not comparison["relocation_qualified"], hex(start))
        status = "different instructions" if comparison else "extent mismatch"
        print(hex(start), len(body), len(native), status, sha(body))
        rows.append(dict(start=start, target_sha256=sha(native), target_length=len(native),
                         source=source, symbol=name, source_sha256=sha(body), source_length=len(body),
                         status=status, relocations=relocs, comparison=comparison))
    data = dict(target_sha256=sha(t.data), paths=paths, rejected=rows)
    for name, blob in [("signers.json", (json.dumps(data, indent=2, sort_keys=True)+"\n").encode()),
                       ("lookups.bin", raw)]:
        file = HERE / name
        if write:
            file.write_bytes(blob)
        require(file.read_bytes() == blob, name)
        print(name, sha(blob))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--reuse", action="store_true")
    args = parser.parse_args()
    if not args.reuse:
        build(args.out.resolve())
    audit(args.out.resolve(), args.write)
