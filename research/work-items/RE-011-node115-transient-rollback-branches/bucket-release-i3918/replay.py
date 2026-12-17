"""#115 outer destructor, offline only. Run at repository root."""
import importlib.util
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

sys.dont_write_bytecode = True
here = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("removal", here.parent/"inner-remove-i3918/replay.py")
r = importlib.util.module_from_spec(spec)
spec.loader.exec_module(r)
va, slot, dest = 0x5be0fe0, 0x64df4a0, 0x635de30
target = r.target(va, va+55, [(0x5be177d, 0x5be0cb0), (0x5be0fc4, 0x5be1020)])
image = r.B.read_bytes()
for a, data in [(0x5be1771, "488d0d68f8ffff"), (0x5be1096, "41ffd6")]:
    assert image[a-4096:][:len(data)//2].hex() == data
    print(hex(a), data)
row, = [x for x in r.run("readelf", "-rW", r.B).splitlines()
        if x.startswith(f"{slot:016x} ")]
assert row.split()[2:] == ["R_X86_64_RELATIVE", f"{dest:x}"]
print(row)
linked = Path("research/work-items/RE-002-node115-jemalloc-source-link/linked-code.bin")
callee = linked.read_bytes()[84307:84307+165]
assert r.digest(callee) == "714fc5cdd28a2587427c9dac8a25685ec09695a3a21bc9af0eb09b29ae503f61"
assert image[dest-4096:][:165] == callee
print("_rjem_sdallocx", hex(dest), r.digest(callee))


def build(d):
    args = ["rustc", "--edition=2024", "-O"]
    lib = d/"libmodel.rlib"
    r.run(*args, "--crate-name=model", "--crate-type=lib", r.S.parent/"lib.rs", "-o", lib)
    args += ["--extern", f"model={lib}"]
    obj = d/"probe.o"
    r.run(*args, "--crate-type=lib", "--emit=obj", "-Crelocation-model=pie",
          here/"probe.rs", "-o", obj)
    print(*r.run("objdump", "-dr", "-Mintel", "-j", ".text.release", obj).splitlines()[4:], sep="\n")
    rel, = [x.split() for x in r.run("objdump", "-r", "-j", ".text.release", obj).splitlines()
            if "R_X86" in x]
    assert int(rel[0], 16) == 50 and rel[1:] == ["R_X86_64_GOTPCREL", "_rjem_sdallocx-0x0000000000000004"]
    r.run("objcopy", "--dump-section", f".text.release={d/'body'}", obj)
    raw = (d/"body").read_bytes()
    assert len(raw) == 55 and raw[50:54] == bytes(4)

    def place(got):
        return raw[:50] + (got-4-(va+50)).to_bytes(4, "little", signed=True) + raw[54:]

    assert place(slot+8) != target
    r.controls(place(slot), target)
    print("wrong GOT rejected")
    r.run("cargo", "build", "--manifest-path", r.S/"Cargo.toml", "--locked", "--offline",
          "--release", "--target-dir", d)
    physical = d/"release/libnode115_transient_rollback_physical.rlib"
    r.run(*args, "--extern", f"physical={physical}", "-L", f"dependency={d}/release/deps",
          here/"differential.rs", "-o", d/"diff")
    print(r.run(d/"diff"))
    return dict(target_sha256=r.pin, component="evm", dependency="rust-core",
                label="transient address bucket drop", va=hex(va), size=len(raw), offset=0,
                compiler_hex=raw.hex(), source_sha256=r.digest(raw),
                target_body_sha256=r.digest(target), placed_equal=55,
                raw_equal=sum(a == b for a,b in zip(raw,target,strict=True)),
                relocations=[dict(offset=50, width=4, kind=rel[1], addend=-4,
                                  symbol="_rjem_sdallocx", got=hex(slot), destination=hex(dest))])


with TemporaryDirectory(dir="work") as a, TemporaryDirectory(dir="work") as b:
    result = build(Path(a))
    assert result == build(Path(b))
print(json.dumps(result, sort_keys=True))
