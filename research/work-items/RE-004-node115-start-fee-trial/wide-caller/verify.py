"""RE-004 #3913. Static comparison of two start-trial state layouts."""
import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ORIGIN = HERE.parents[1] / "RE-010-node115-fee-trial-sub-account"
spec = importlib.util.spec_from_file_location("trial", ORIGIN / "verify.py")
trial = importlib.util.module_from_spec(spec)
spec.loader.exec_module(trial)
base, d = trial.base, trial.d
require = d.require
wide, compact = 0x5133510, 0x51336a0
probe = (ORIGIN / "fee_trial.rs").read_bytes()
require(d.digest(probe) == "5d45151507829e6a313f8be3c6e8c0326ea7550e4e56ff307574fa39cb921305",
        "MIT probe revision")


def build(delta):
    # The clock stays fixed. All state fields starting at trials move together.
    src = probe.decode()
    first = src.index("#[global_allocator]")
    src = src[:first] + src[src.index("type User"):]
    for offset in (0x7d8, 0x7e0, 0xb9a, 0xb9b, 0x3c58, 0x3c60, 0x3ca0):
        src = src.replace(hex(offset), hex(offset + delta))
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        out = Path(tmp)
        (out / "fee_trial.rs").write_text(src)
        subprocess.run(["rustc", "+1.95.0", *base.FLAGS, "fee_trial.rs"], cwd=out, check=True)
        row, = [r for obj in out.glob("probe.probe.*.rcgu.o")
                if obj.read_bytes().startswith(b"\x7fELF")
                for r in base.functions(d.Object(obj.read_bytes()), "fee_trial.rs")]
    return dict(row, copy="timed", rust_sha256=d.digest(src.encode()))


def main():
    frames = base.u.Frames(d.read_target(d.NODE.read_bytes()))
    print("RE-004 #3913 node115", d.SHA)
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip(), *base.FLAGS)
    rows = {}
    for va, delta in [(wide, 0xb70), (compact, 0)]:
        base.TARGETS = {va: trial.TARGETS[compact]}
        row = build(delta)
        require(row == build(delta), "repeated build")
        rows[va] = row
        result, = base.check(frames, [row])
        body = result.pop("body")
        target = frames.read(va, len(body))
        require(len(target) == 391 and result["end"] == va + 391, "extent")
        print(hex(va), result["comparison"], "CFI trailing nop delta", result["trailing_nops"])
        print("target", target.hex())
        print("calls", trial.FEE_TRIAL)
        if va == wide:
            print(json.dumps(dict(flags=base.FLAGS, object=row, record=result), sort_keys=True))
        # Rebind at the other VA before comparing, so call displacements cannot
        # explain the observed difference between the two layouts.
        other = compact if va == wide else wide
        placed = base.place(frames, *base.imports(frames.image), other, trial.FEE_TRIAL, row)
        diff = [i for i, (a, b) in enumerate(zip(placed, frames.read(other, 391), strict=True)) if a != b]
        require(len(diff) == 16, "layout negative control")
        print("wrong layout mismatch offsets", diff)
        for field in row["relocations"]:
            bad = dict(field, addend=0)
            fields = [bad if f is field else f for f in row["relocations"]]
            try:
                base.check(frames, [dict(row, relocations=fields)])
            except ValueError as error:
                require("operand" in str(error), "unexpected rejection")
            else:
                raise ValueError("bad addend accepted")
        print("four changed addends rejected")
    require(rows[wide]["cfi"] == rows[compact]["cfi"], "CFI across layouts")


if __name__ == "__main__":
    main()
