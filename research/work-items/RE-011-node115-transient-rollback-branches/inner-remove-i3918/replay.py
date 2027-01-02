"""Run from repo root. Only compile Rust and inspect ELF files."""
import hashlib
from pathlib import Path
import subprocess as sp
import tempfile

B = Path("artifacts/node/115/hl-node")
S = Path("src/node115-transient-rollback-branches/physical")
pin = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def run(*args):
    return sp.check_output(args, text=True)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def target(start, end, calls):
    image = B.read_bytes()
    print("node115", digest(image))
    assert digest(image) == pin
    for cmd in ["rustc", "cargo", "readelf", "objcopy", "objdump", "python3"]:
        print(run(cmd, "--version").splitlines()[0])
    assert "1.95.0" in run("rustc", "-V")
    frames = run("readelf", "-wf", B)
    line, = [x for x in frames.splitlines() if f"pc={start:016x}..{end:016x}" in x]
    print(line)
    for site, dest in calls:
        data = image[site-4096:site-4091]
        assert data[0] == 232 and site + 5 + int.from_bytes(data[1:], "little", signed=True) == dest
        print(hex(site), data.hex(), "call", hex(dest))
    print(run("objdump", "-Mintel", "-d", f"--start-address={start}", f"--stop-address={end}", B))
    return image[start-4096:end-4096]


def build(folder, name):
    args = ["cargo", "rustc", "--release", "--offline", "--locked", "--manifest-path",
            str(S/"Cargo.toml"), "--target-dir", str(folder), "--", "--emit=obj"]
    run(*args)
    obj, = sorted((folder/"release/deps").glob("node115_transient_rollback_physical-*.o"))
    line, = [x for x in run("nm", "-S", obj).splitlines() if name in x]
    _, size, kind, symbol = line.split()
    section = ".text." + symbol
    raw = folder/"raw"
    run("objcopy", "--dump-section", f"{section}={raw}", obj)
    data = raw.read_bytes()
    assert kind == "T" and len(data) == int(size, 16)
    rel = run("objdump", "-r", "-j", section, obj).splitlines()[3:]
    print(name, len(data), digest(data), data.hex(), *rel, sep="\n")
    return data, rel, obj


def controls(data, expected):
    assert data == expected
    for i in range(len(data)):
        altered = bytearray(data)
        altered[i] ^= 1
        assert altered != expected
    assert data[:-1] != expected and data + b'\0' != expected
    print("rejected single-bit changes", len(data), "extent changes 2")


if __name__ == "__main__":
    expected = target(0x5be1140, 0x5be129c, [(0x5be3a0c, 0x5be3340), (0x5be33ca, 0x5be1140)])
    for _ in range(2):
        with tempfile.TemporaryDirectory(dir="work") as tmp:
            data, rel, _obj = build(Path(tmp), "remove_hashed")
            assert not any("R_X86" in x for x in rel)
            controls(data, expected)
    print("remove raw equal 348/348, no masks")
