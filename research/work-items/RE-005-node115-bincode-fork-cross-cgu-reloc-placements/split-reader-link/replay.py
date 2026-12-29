"""One link with two Rust error symbols and one error body."""
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "upper-reader-link"))
import compare as c

TEXT = (".flm", ".flj", ".fj", ".sm", ".err", ".sj")
TABLES = (".tlm", ".tlj", ".tj", ".tsm", ".tsj")


def run(out, *args):
    subprocess.run(args, cwd=out, check=True)


def compile_pair(out, body):
    (out / "combined.rs").write_text((c.HARNESS / "caller_a.rs").read_text(encoding="utf-8") + "\n" + body, encoding="utf-8")
    flags = c.FLAGS + ["--extern", "bincode_fork=libbincode_fork.rlib"]
    run(out, *flags, "--emit=link,obj", HERE / "split.rs")
    run(out, *flags, "--extern", "split=libsplit.rlib", "--emit=obj", "combined.rs")
    return (out / "combined.o").read_bytes(), (out / "split.o").read_bytes()


def link(out):
    run(out, c.LLD, "-flavor", "gnu", "-pie", "-e", "0", "--gc-sections",
        "--no-relax", "--icf=all", "-T", HERE / "lower.ld", "-o", "linked",
        "combined.o", "split.o")
    return (out / "linked").read_bytes()


def main():
    if not __debug__:
        raise SystemExit("run without -O")
    target = (c.ROOT / "artifacts/node/115/hl-node").read_bytes()
    assert c.sha(target) == c.SHA
    print(c.SHA, sys.version.split()[0], c.capstone.__version__)
    for cmd in [c.RUST + ["-Vv"], [c.LLD, "-flavor", "gnu", "--version"]]:
        print(subprocess.check_output(cmd, text=True).strip())
    ends = {r["start"]: r["end"] for r in c.fde_extents(target)[1]}
    body = (HERE / "lower.rs").read_text(encoding="utf-8")
    with tempfile.TemporaryDirectory(dir=c.ROOT / "work") as tmp:
        for i in range(2):
            out = Path(tmp) / str(i)
            out.mkdir()
            c.compile_object(out)
            obj, helper = compile_pair(out, body)
            image = link(out)
            print(i, c.sha(obj), c.sha(helper), c.sha(image))
            if i == 0:
                first = obj, helper, image
            else:
                assert first == (obj, helper, image)
        c.check(target, ends, obj, image, TEXT, TABLES, (HERE / "lower.ld").read_text(encoding="utf-8"))
        slots = c.rows(image, 0x64e7f70, 0x64e7f90)
        assert slots[0x64e7f78] == slots[0x64e7f88] == (8, 0x5822700)
        reject, = [c.part(helper, s) for s in c.sections(helper)
                   if s["name"].startswith(".text.") and "reject" in s["name"]]
        assert reject == c.part(image, next(s for s in c.sections(image) if s["name"] == ".err"))
        print("separate rejection object", reject.hex())
        # Removing ICF needs space for the second body beyond the first.
        layout = (HERE / "lower.ld").read_text(encoding="utf-8").replace("0x5822710", "0x5822730")
        (out / "spaced.ld").write_text(layout, encoding="utf-8")
        run(out, c.LLD, "-flavor", "gnu", "-pie", "-e", "0", "--gc-sections",
            "--no-relax", "--icf=none", "-T", "spaced.ld", "-o", "separate",
            "combined.o", "split.o")
        bad = c.rows((out / "separate").read_bytes(), 0x64e7f70, 0x64e7f90)
        print("without folding", hex(bad[0x64e7f78][1]), hex(bad[0x64e7f88][1]))
        assert bad[0x64e7f78] != bad[0x64e7f88]
        # Root-level generics put the usize symbols ahead of u32 in this object.
        flat = body[body.index("    #[inline(never)]"):].replace("\n}\npub fn read_index", "\npub fn read_index")
        compile_pair(out, flat)
        wrong = c.rows(link(out), 0x64e7f70, 0x64e7f90)
        print("root module slots", [hex(v[1]) for _, v in sorted(wrong.items())])
        assert wrong[0x64e7f70] == slots[0x64e7f80] and wrong[0x64e7f80] == slots[0x64e7f70]
        alt = body.replace("            v @ 0..=250 => (usize::from(v), 1),\n", "")
        alt = alt.replace("_ => return split::reject(IntegerType::Usize, IntegerType::Reserved),",
                          "255 => return split::reject(IntegerType::Usize, IntegerType::Reserved),\n"
                          "        v => (usize::from(v), 1),")
        other, _ = compile_pair(out, alt)
        sizes = [s["size"] for s in c.sections(other) if "lower_index" in s["name"]
                 and s["name"].startswith((".text.", ".rodata."))]
        print("default literal arm", sizes)
        assert sizes == [223, 20]
        run(out, *c.RUST, "--edition=2021", "--test", "-O", "-Coverflow-checks=yes",
            "--extern", "bincode_fork=libbincode_fork.rlib", "--extern", "split=libsplit.rlib",
            HERE / "check.rs", "-o", "tests")
        sys.stdout.flush()
        output = subprocess.check_output(["./tests", "--test-threads=1"], cwd=out, text=True)
        print(output.split("; finished in")[0].strip())


if __name__ == "__main__":
    main()
