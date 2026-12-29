"""Run from repository root. Only independently compiled Rust executes."""
import hashlib
import itertools
import pathlib
import platform
import subprocess
import tempfile

target = pathlib.Path("artifacts/node/115/hl-node")
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
src = pathlib.Path("src/node115-risk-candidate-scan")
sha = lambda b: hashlib.sha256(b).hexdigest()


def run(*args):
    return subprocess.check_output(args, text=True)


def inspect_target(windows):
    if not __debug__:
        raise RuntimeError("assertions required")
    data = target.read_bytes()
    assert sha(data) == digest
    print("RE-012 #3921 Linux x86-64 #115", digest, platform.machine(), platform.python_version())
    for tool in ["readelf", "objdump", "rustc"]:
        print(run(tool, "--version").splitlines()[0])
    frames = run("readelf", "-wf", target)
    for bounds in ["2c7fd80..0000000002c80666", "2f063f0..0000000002f06b22"]:
        line, = [s for s in frames.splitlines() if "FDE" in s and "pc=000000000" + bounds in s]
        print(line)
    rel = run("readelf", "-rW", target)
    for slot, dest in [(0x64e7f28, "2f063f0"), (0x64e8ba8, "38b54b0"),
                       (0x64e8bb0, "3beb700"), (0x64e4ea8, "4524e40")]:
        line, = [s for s in rel.splitlines() if s.startswith(f"{slot:016x} ")]
        assert line.split()[-2:] == ["R_X86_64_RELATIVE", dest]
        print(line)
    for start, end, expected, change in windows:
        raw = bytearray(data[start-4096:end-4096])
        assert sha(raw) == expected
        raw[change-start] ^= 1
        assert sha(raw) != expected
        print(hex(start), expected, "bit flip rejected at", hex(change))
        print(run("objdump", "-d", "-Mintel", "--insn-width=16", f"--start-address={start}",
                  f"--stop-address={end}", target).rstrip())


def compare(module, body, cases):
    source = src / module
    print(source, sha(source.read_bytes()))
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        path = pathlib.Path(tmp)
        main = path / "main.rs"
        main.write_text(f'#[path="{source.resolve()}"] mod candidate;\n' + body, encoding="utf-8")
        stdin = "".join(" ".join(map(str, k)) + "\n" for k in cases)
        for opt in ["0", "3"]:
            exe = path / "check"
            subprocess.run(["rustc", "--edition=2021", "-C", "opt-level="+opt,
                            main, "-o", exe], check=True)
            got = subprocess.check_output([exe], input=stdin, text=True).splitlines()
            assert got == list(cases.values())
            print("opt", opt, "matched", len(got), "of", len(cases), sha("\n".join(got).encode()))


def add(a, b):
    # ADD with OF followed by SAR/XOR and CMOVO on the repeated ADD.
    sign = 1 << 63
    bits = (a + b) % (2 * sign)
    if ~(a ^ b) & (bits ^ a) & sign:
        bits = sign ^ ((2 * sign - 1) if bits & sign else 0)
    return bits - 2 * sign if bits & sign else bits


if __name__ == "__main__":
    inspect_target([
        (0x2c80121, 0x2c8014b, "0e8ee879bb2ebd87de2bb34a178abe3739c9369397a2f094ab703ef19bb7009f", 0x2c80137),
        (0x2f063f0, 0x2f0641b, "881fb96673612ba7f80343cb526554dd7d14969f0c92fe06a3baae56f503a3ee", 0x2f06408),
        (0x2f065d6, 0x2f06693, "6a85146d3ca5a5e3076b951c06c9d63d95190381548cdcc6679dc639bf54dd9c", 0x2f06652),
        (0x2f06a3f, 0x2f06acf, "c27b2a1ce4215cd5df10636392f12e208c24739734d3b62d47998fd1c8735aa8", 0x2f06ac0),
    ])
    m = 1 << 63
    edges = [-m, 1-m, -2, -1, 0, 1, 2, m-2, m-1]
    cases = {(a,b,c): "stop" if c < 0 else str(add(add(a,b),c))
             for a,b,c in itertools.product(edges, repeat=3)}
    wrong = sum(str(min(m-1, max(-m, a+b+c))) != v
                for (a,b,c),v in cases.items() if c >= 0)
    assert wrong
    print("single final clamp mismatches", wrong)
    compare("base.rs", """
fn main() {
    for line in std::io::stdin().lines() {
        let line = line.unwrap();
        let mut v = line.split_whitespace().map(|x| x.parse().unwrap());
        match candidate::scan_base(v.next().unwrap(), v.next().unwrap(), v.next().unwrap()) {
            Ok(n) => println!("{n}"),
            Err(_) => println!("stop"),
        }
    }
}
""", cases)
