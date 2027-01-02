"""RE-001 #3906. Static comparison of counted sender drops on node #115."""
from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys

import capstone
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
BASE = Path("research/work-items/RE-008-node115-consensus-sender-arc-drop-bytes")
sys.path[:0] = ["tools", str(BASE)]
import rebuild as prior
from fde_extents import eh_frame_records
from vaults_registry_i3925 import load

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SHARD = "research/byte-windows/fp-foundation.json"
OUT = Path("work/re001-counted")
# Message layout witness, stride, list close. All builds use four codegen units.
TYPES = {
    "shared": ("Arc<u64>", 8, 0x581c340),
    "counter": ("Arc<Y>", 8, 0x581c340),
    "words": ("[u64;5]", 40, 0x581bfc0),
    "buffer": ("([u64;8],Vec<u8>)", 88, 0x581be00),
}
# Start, caller FDE, call/jump, variant, channel finalizer slot and RELATIVE addend.
CASES = [
    (0x4de74b0, 0x4df68c0, 0x4df695b, "shared", 0x64e4ca0, 0x5a8c3e0),
    (0x51af5c0, 0x51c3c40, 0x51c3ceb, "shared", 0x64e4ca0, 0x5a8c3e0),
    (0x57d6fe0, 0x57e35b0, 0x57e3663, "shared", 0x64e4ca0, 0x5a8c3e0),
    (0x5a3ba30, 0x5a6e1e0, 0x5a70345, "counter", 0x64e4ca0, 0x5a8c3e0),
    (0x5a3d570, 0x5a4bab0, 0x5a4bb03, "words", 0x64e7230, 0x5a8b510),
    (0x5a59d10, 0x5a4bab0, 0x5a4baf0, "words", 0x64e72f8, 0x5a8d5b0),
    (0x5a5a300, 0x5a6e1e0, 0x5a70097, "buffer", 0x64e7300, 0x5a8d420),
    (0x5b0a910, 0x5b22940, 0x5b229f3, "shared", 0x64e4ca0, 0x5a8c3e0),
]


def digest(data):
    return sha256(data).hexdigest()


def compile_all():
    subprocess.run(["sha256sum", "--quiet", "-c", "MANIFEST.sha256"], cwd=BASE, check=True)
    root = OUT / "probe"
    for name in ("Cargo.lock", "Cargo.toml", "src/main.rs", "up/Cargo.toml"):
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(BASE / name, root / name)
    lib = (BASE / "up/src/lib.rs").read_text()
    original, = [line for line in lib.splitlines() if line.startswith("pub struct M ")]
    path = root / "up/src/lib.rs"
    path.parent.mkdir(exist_ok=True)
    env = dict(os.environ, CARGO_PROFILE_RELEASE_CODEGEN_UNITS="4",
               RUSTFLAGS="-C link-arg=-Wl,--emit-relocs")
    cmd = ["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "-j4",
           "--manifest-path", str(root / "Cargo.toml"), "--target-dir", str(OUT / "target")]
    print("CARGO_PROFILE_RELEASE_CODEGEN_UNITS=4 RUSTFLAGS='-C link-arg=-Wl,--emit-relocs'", *cmd)
    builds = {}
    for iteration in range(2):
        for key, (typ, stride, _) in TYPES.items():
            replacement = (f"pub struct M(pub {typ});\n"
                           f"const _: [(); {stride}] = [(); std::mem::size_of::<M>()];")
            path.write_text(lib.replace(original, replacement))
            subprocess.run(cmd, env=env, check=True)
            data = (OUT / "target/release/sender-arc-drop").read_bytes()
            name, pc, body, rels = prior.function_and_relocations(data, prior.TARGETS[0]["symbol"])
            print("build", iteration+1, key, digest(path.read_bytes()), hex(pc), len(body), digest(body))
            if not (builds.setdefault(key, data) == data):
                raise AssertionError()
    return builds


class Image:
    def __init__(self, data):
        self.data = data
        self.frames = {r["start"]: r for r in eh_frame_records(data)[1]}
        elf = ELFFile(BytesIO(data))
        self.slots = {a: c for a, b, c in struct.iter_unpack(
            "<QQq", elf.get_section_by_name(".rela.dyn").data()) if b == 8}
        self.plt = {}
        plt = elf.get_section_by_name(".rela.plt")
        symbols = elf.get_section(plt["sh_link"])
        for r in plt.iter_relocations():
            self.plt[r["r_offset"]] = symbols.get_symbol(r["r_info_sym"]).name

    def read(self, va, size):
        return prior.va_bytes(self.data, va, size)

    def body(self, va):
        return self.read(va, self.frames[va]["end"] - va)

    def unwind(self, va):
        frame = self.frames[va]
        fde, lsda = frame["fde"], frame["lsda"]
        n, = struct.unpack("<I", self.read(fde, 4))
        # zPLR FDE after pc, range, augmentation length and LSDA pointer.
        if not (self.read(fde+16, 1) == b"\x04"):
            raise AssertionError()
        if not (self.read(lsda, 2) == b"\xff\x9b"):
            raise AssertionError()
        size = self.read(lsda+2, 1)[0]
        if not (size < 128):
            raise AssertionError()
        return self.read(fde+21, n-17), self.read(lsda, 3+size)


def destination(body, pc, offset):
    return pc + offset + 4 + struct.unpack_from("<i", body, offset)[0]


def helper(source, target, pc, va):
    a, b = source.body(pc), target.body(va)
    if len(a) != len(b):
        print("helper", hex(pc), hex(va), "extent mismatch", len(a), len(b))
        return
    # Diagnostic only. Follow the actual linked function, then compare all bytes
    # except its own linker fields. No additional registrations.
    rows = prior.shdrs(source.data)
    fields = set()
    for _, typ, _, _, off, size, _, info, _, _ in rows:
        if typ != 4 or not rows[info][3] <= pc < rows[info][3]+rows[info][5]:
            continue
        for addr, kind, add in struct.iter_unpack("<QQq", source.data[off:off+size]):
            if pc <= addr < pc+len(a):
                if not (kind & 0xffffffff in (2, 4, 9) and add == -4):
                    raise AssertionError()
                fields.update(range(addr-pc, addr-pc+4))
    diffs = [i for i, (x, y) in enumerate(zip(a, b)) if x != y and i not in fields]
    print("helper", hex(pc), hex(va), len(a), "raw", sum(x == y for x, y in zip(a, b)),
          "fields", [i for i in sorted(fields) if i-1 not in fields],
          "outside differences", len(diffs))
    return not diffs


def replay():
    target = Image(prior.target_data())
    if not (digest(target.data) == SHA):
        raise AssertionError()
    print("RE-001 #3906 node115", SHA)
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip(),
          "pyelftools", elftools.__version__, "capstone", capstone.__version__)
    variants = {k: Image(v) for k, v in compile_all().items()}
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    records, blob, offsets = [], b"", {}
    for start, caller, site, key, chan, final in CASES:
        src = variants[key]
        sym, pc, body, rels = prior.function_and_relocations(src.data, prior.TARGETS[0]["symbol"])
        typ, stride, close = TYPES[key]
        target_body = target.body(start)
        end = start + len(target_body)
        if not (src.body(pc) == body and len(body) == len(target_body)):
            raise AssertionError()
        if not (len(body) == (238 if key == "shared" else 222)):
            raise AssertionError()
        call, = [i for i in md.disasm(target.body(caller), caller) if i.address == site]
        if not (call.mnemonic in ("call", "jmp") and call.operands[0].type == capstone.x86.X86_OP_IMM):
            raise AssertionError()
        if not (call.operands[0].imm == start):
            raise AssertionError()
        print(hex(caller), hex(site), call.bytes.hex(), call.mnemonic, hex(start), hex(end), key)
        cfi, lsda = target.unwind(start)
        if not ((cfi, lsda) == src.unwind(pc)):
            raise AssertionError()
        print("FDE", hex(target.frames[start]["fde"]), "CFI", cfi.hex(),
              "LSDA", hex(target.frames[start]["lsda"]), lsda.hex())
        counter = 0x64e4ca8 if key == "shared" else 0x64e6eb0
        # Verify the exact order and kind of all emitted operands.
        close_call = (4, "5close", close, None)
        channel_drop = (9, "9drop_slow", chan, final)
        counter_drop = (9, "9drop_slow", counter, 0x5a8c0f0)
        panic = (9, "panic_in_cleanup", 0x64df4c0, 0x1680cab)
        expected = [close_call, channel_drop, counter_drop, channel_drop, counter_drop,
                    (4, "_Unwind_Resume", 0x63f0a50, None), panic]
        if key == "shared":
            expected.append(panic)
        fields, bindings, mask, seen = [], [], set(), {}
        for r, (kind, name, dest, slot) in zip(rels, expected, strict=True):
            off = r["offset"]
            if not (r["type"] == kind and name in r["symbol"] and r["addend"] == -4):
                raise AssertionError()
            if not (body[off-1] == 0xe8 if kind == 4 else body[off-2:off] in (b"\xff\x15", b"\xff\x25")):
                raise AssertionError()
            actual = destination(body, pc, off)
            if slot is not None:
                if not (target.slots[dest] == slot and slot in target.frames):
                    raise AssertionError()
                resolved = src.slots[actual]
                if not (resolved in src.frames):
                    raise AssertionError()
            elif dest == close:
                resolved = actual
                if not (struct.unpack_from("<I", target.body(close), 0x26)[0] == stride*32):
                    raise AssertionError()
            else:
                for image, addr in [(src, actual), (target, dest)]:
                    jump = image.read(addr, 6)
                    if not (jump[:2] == b"\xff\x25"):
                        raise AssertionError()
                    if not (image.plt[destination(jump, addr, 2)] == "_Unwind_Resume"):
                        raise AssertionError()
                resolved = actual
            value = (actual, resolved, r["symbol"])
            if not (seen.setdefault(dest, value) == value):
                raise AssertionError()
            fields.append(dict(offset=off, kind=kind, width=4, addend=-4))
            bindings.append(dict(symbol=r["symbol"], source=actual, target=dest, relative_addend=slot))
            mask.update(range(off, off+4))
            print(f"+{off:#x} kind={kind} {name} {actual:#x} -> {dest:#x}",
                  hex(slot) if slot else "direct")
        if not (len(mask) == 4*len(fields)):
            raise AssertionError()
        if not (seen[chan][1] != seen[counter][1]):
            raise AssertionError()
        if not (helper(src, target, seen[close][1], close)):
            raise AssertionError()
        if not (helper(src, target, seen[counter][1], 0x5a8c0f0)):
            raise AssertionError()
        matched = helper(src, target, seen[chan][1], final)
        if not (bool(matched) == (key == "words")):
            raise AssertionError()

        def same(candidate):
            return (len(candidate) == len(body)
                    and all(x == y for i, (x, y) in enumerate(zip(body, candidate)) if i not in mask)
                    and all(destination(candidate, start, f["offset"]) == b["target"]
                            for f, b in zip(fields, bindings)))

        if not (same(target_body) and not same(target_body[:-1]) and not same(target_body+b"\xcc")):
            raise AssertionError()
        for i in range(len(body)):
            bad = bytearray(target_body)
            bad[i] ^= 1
            if not (not same(bad)):
                raise AssertionError()
        raw = sum(x == y for x, y in zip(body, target_body))
        print("raw", raw, "/", len(body), "unmasked equal", len(body)-len(mask),
              "mutations rejected", len(body), "plus short and long")
        if key not in offsets:
            offsets[key] = len(blob)
            blob += body
        records.append(dict(start=start, end=end, label=typ, symbol=sym, source_offset=offsets[key],
                            source_body_sha256=digest(body), target_body_sha256=digest(target_body),
                            raw_equal_bytes=raw, unmasked_equal_bytes=len(body)-len(mask),
                            relocations=fields, bindings=bindings))
    return records, blob


def main():
    if not __debug__ or sys.argv[1:]:
        raise SystemExit("Use python3 replay.py with assertions enabled")
    records, blob = replay()
    doc = dict(target_sha256=SHA, records=records)
    if not ((HERE / "windows.json").read_text() == json.dumps(doc, indent=2) + "\n"):
        raise AssertionError()
    if not ((HERE / "bodies.bin").read_bytes() == blob):
        raise AssertionError()
    # The eight intervals already have other candidates. Require one
    # owner per complete FDE and identical target hashes, never upsert.
    windows = load()["windows"]
    for r in records:
        owner, = [w for w in windows if w["target"] == "node115"
                  and w["start"] < r["end"] and w["end"] > r["start"]]
        if not (all(owner[k] == r[k] for k in ("start", "end", "target_body_sha256"))):
            raise AssertionError()
        print(hex(r["start"]), "existing", owner["id"])
    print("verified", len(records), "alternative comparisons, zero new windows")


if __name__ == "__main__":
    main()
