"""RE-001 #3906. Static Arc channel finalization comparison."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
sys.path.insert(0, "research/work-items/RE-001-node115-foundation-counted-drops")
from replay import (BASE, Image, SHA, SHARD, capstone, destination, digest, elftools,
                    helper, prior)
from vaults_registry_i3925 import load, upsert_windows

OUT = Path("work/re001-finalize")
START, END = 0x5a8c3e0, 0x5a8c526
EXPECTED = [
    (38, 9, "9drop_slow", 0x64e4cb8, 0x5a8e7c0),
    (55, 4, "3pop", 0x5819960, None),
    (122, 9, "9drop_slow", 0x64e4cb8, 0x5a8e7c0),
    (136, 9, "_rjem_sdallocx", 0x64df4a0, 0x635de30),
    (232, 9, "_rjem_sdallocx", 0x64df4a0, 0x635de30),
    (308, 9, "_rjem_sdallocx", 0x64df4a0, 0x635de30),
    (316, 4, "_Unwind_Resume", 0x63f0a50, None),
    (322, 9, "panic_in_cleanup", 0x64df4c0, 0x1680cab),
]


def build():
    subprocess.run(["sha256sum", "--quiet", "-c", "MANIFEST.sha256"], cwd=BASE, check=True)
    root = OUT / "probe"
    for name in ("Cargo.lock", "Cargo.toml", "up/Cargo.toml"):
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(BASE / name, root / name)
    env = dict(os.environ, CARGO_PROFILE_RELEASE_CODEGEN_UNITS="4",
               RUSTFLAGS="-C link-arg=-Wl,--emit-relocs")
    cmd = ["cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked", "-j3",
           "--manifest-path", str(root / "Cargo.toml"), "--target-dir", str(OUT / "target")]
    print("CARGO_PROFILE_RELEASE_CODEGEN_UNITS=4 RUSTFLAGS='-C link-arg=-Wl,--emit-relocs'", *cmd)
    selected = None
    for rotation, size in ((None, 164), (8, 360), (4, 326), (4, 326)):
        for name, dest in (("main.rs", "src"), ("lib.rs", "up/src")):
            (root / dest).mkdir(exist_ok=True)
            shutil.copyfile(HERE / name, root / dest / name)
        args = [] if rotation is None else [
            "--", "-C", "llvm-args=-inline-threshold=300",
            "-C", f"llvm-args=-rotation-max-header-size={rotation}"]
        subprocess.run(cmd + args, env=env, check=True)
        data = (OUT / "target/release/sender-arc-drop").read_bytes()
        # Pin the channel specialization from the locked build. Check the
        # selected body by its Rx::pop and message Arc edges below.
        sym, pc, body, fields = prior.function_and_relocations(
            data, [b"9drop_slow17h9a5f185599b0ce8cE"])
        print("build", args, sym, hex(pc), len(body), digest(body))
        if not (len(body) == size):
            raise AssertionError()
        if rotation == 4:
            if selected is not None:
                if not (selected == data):
                    raise AssertionError()
            selected = data
    return Image(selected), pc, body, fields


def compare():
    target = Image(prior.target_data())
    if not (digest(target.data) == SHA):
        raise AssertionError()
    print("RE-001 #3906 node115", SHA)
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip(),
          "capstone", capstone.__version__, "pyelftools", elftools.__version__)
    source, pc, body, rels = build()
    original = target.body(START)
    if not (source.body(pc) == body and len(original) == len(body) == END-START):
        raise AssertionError()
    print(hex(START), hex(END), digest(original))
    if not (target.slots[0x64e4ca0] == START):
        raise AssertionError()
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    for caller in (0x4de74b0, 0x51af5c0, 0x57d6fe0, 0x5a3ba30, 0x5b0a910):
        sites = [hex(i.address) for i in md.disasm(target.body(caller), caller)
                 if i.mnemonic == "call" and i.operands[0].type == capstone.x86.X86_OP_MEM
                 and i.operands[0].mem.base == capstone.x86.X86_REG_RIP
                 and i.address+i.size+i.disp == 0x64e4ca0]
        if not (len(sites) == 2):
            raise AssertionError()
        print("caller", hex(caller), sites, "via 0x64e4ca0")
    scfi, slsda = source.unwind(pc)
    tcfi, tlsda = target.unwind(START)
    if not (scfi == tcfi + bytes(4) and slsda == tlsda):
        raise AssertionError()
    print("FDE", hex(target.frames[START]["fde"]), "CFI", tcfi.hex(), "source", scfi.hex(),
          "LSDA", hex(target.frames[START]["lsda"]), tlsda.hex())
    fields, bindings, mask, seen = [], [], set(), {}
    for r, (off, kind, stem, dest, addend) in zip(rels, EXPECTED, strict=True):
        if not (r["offset"] == off and r["type"] == kind and stem in r["symbol"]):
            raise AssertionError()
        if not (r["addend"] == -4 and r["width"] == 4):
            raise AssertionError()
        va = destination(body, pc, off)
        if kind == 9:
            if not (target.slots[dest] == addend and addend in target.frames):
                raise AssertionError()
            if not (source.slots[va] in source.frames):
                raise AssertionError()
        elif stem == "_Unwind_Resume":
            for img, addr in ((source, va), (target, dest)):
                jump = img.read(addr, 6)
                if not (jump[:2] == b"\xff\x25" and img.plt[destination(jump, addr, 2)] == stem):
                    raise AssertionError()
        if not (seen.setdefault(dest, va) == va):
            raise AssertionError()
        fields.append(dict(offset=off, width=4, kind=kind, addend=-4))
        bindings.append(dict(symbol=r["symbol"], source=va, target=dest, relative_addend=addend))
        mask.update(range(off, off+4))
        print(f"+{off:#x} kind={kind} {r['symbol']} {va:#x} -> {dest:#x}",
              hex(addend) if addend else "direct")
    if not (helper(source, target, seen[0x5819960], 0x5819960)):
        raise AssertionError()
    if not (helper(source, target, source.slots[seen[0x64e4cb8]], 0x5a8e7c0)):
        raise AssertionError()

    def same(candidate):
        return (len(candidate) == len(body)
                and all(x == y for i, (x, y) in enumerate(zip(body, candidate)) if i not in mask)
                and all(destination(candidate, START, off) == dest
                        for off, _, _, dest, _ in EXPECTED))

    if not (same(original) and not same(original[:-1]) and not same(original+b"\xcc")):
        raise AssertionError()
    for i in range(len(body)):
        bad = bytearray(original)
        bad[i] ^= 1
        if not (not same(bad)):
            raise AssertionError()
    raw = sum(x == y for x, y in zip(original, body))
    print("raw", raw, "of", len(body), "outside fields", len(body)-len(mask),
          "mutations rejected", len(body), "plus short and long")
    return body, dict(target_sha256=SHA, start=START, end=END, raw_equal_bytes=raw,
                      target_body_sha256=digest(original), source_body_sha256=digest(body),
                      unmasked_equal_bytes=len(body)-len(mask), relocations=fields, bindings=bindings)


def main():
    if not __debug__ or sys.argv[1:] not in ([], ["--register"]):
        raise SystemExit("Use python3 compare.py [--register] with assertions enabled")
    body, record = compare()
    ev, binary = HERE / "windows.json", HERE / "bodies.bin"
    files = {ev: (json.dumps(record, indent=2)+"\n").encode(), binary: body}
    pins = {str(k): digest(v) for k, v in files.items()}
    row = dict(id="node115-foundation-channel-finalize-5a8c3e0",
               label="Arc::drop_slow for Tokio channel of shared buffers (layout witness)",
               component="foundation", dependency="rust-alloc", target="node115",
               start=START, end=END, target_body_sha256=record["target_body_sha256"],
               source=dict(path=str(binary), encoding="binary", offset=0, body_sha256=digest(body)),
               source_kind="rustc 1.95.0 ThinLTO linked Arc channel finalizer",
               boundary_basis="Complete .text FDE with ten caller edges through RELATIVE slot",
               evidence=str(ev), relocations=dict(path=str(ev), pointer=["relocations"]))
    registry = load()
    for w in registry["windows"]:
        if w["target"] == "node115" and w["start"] < END and w["end"] > START:
            if not (row == w):
                raise AssertionError(w["id"])
    if "--register" in sys.argv:
        for path, data in files.items():
            path.write_bytes(data)
        upsert_windows([row], shard=SHARD, evidence=pins)
    else:
        if not (all(path.read_bytes() == data for path, data in files.items())):
            raise AssertionError()
        if not (all(registry["evidence_sha256"][k] == v for k, v in pins.items())):
            raise AssertionError()
        if not (row in registry["windows"]):
            raise AssertionError()
    print("verified 1 rust-alloc window", len(body), "bytes")


if __name__ == "__main__":
    main()
