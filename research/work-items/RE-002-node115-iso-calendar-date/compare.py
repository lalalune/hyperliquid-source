"""Compare independently compiled Chrono against the reconstruction; no captured ELF execution."""
from itertools import product
from pathlib import Path
import subprocess as sp
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]


def cases():
    for year, month, day, gap, suffix in product(
        ("0000", "1", "0160", "1900", "2000", "2024", "262142", "+262142",
         "+262143", "-262143", "-262144", "+99999999999999999999", "+",
         "01000", "-0", "４"),
        ("0", "1", "02", "04", "12", "13", "000", "ab", ""),
        ("0", "1", "28", "29", "30", "31", "32", "005", "a", ""),
        ("", " ", "\u2009", "\t"),
        ("", "\r\n", " trailing"),
    ):
        yield f"{gap}{year}{gap}-{gap}{month}{gap}-{gap}{day}{suffix}"
    sample = " 2024 - 02 - 29 "
    for i in range(len(sample) + 1):
        yield sample[:i]


def main():
    inputs = list(cases())
    data = "".join(s.encode().hex() + "\n" for s in inputs)
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        sp.run(
            ["cargo", "build", "--locked", "--offline", "--manifest-path",
             HERE / "reference/Cargo.toml", "--target-dir", tmp / "target"], check=True,
        )
        sp.run(
            ["rustc", "--crate-type", "rlib", "--crate-name", "node115_daycount_date",
             "--edition", "2024", ROOT / "src/node115-daycount-date/src/lib.rs",
             "-o", tmp / "libnode115_daycount_date.rlib"], check=True,
        )
        sp.run(
            ["rustc", "--edition", "2024", HERE / "reconstruction_probe.rs",
             "--extern", f"node115_daycount_date={tmp / 'libnode115_daycount_date.rlib'}",
             "-o", tmp / "candidate"], check=True,
        )
        expected = sp.check_output([tmp / "target/debug/iso-calendar-reference-probe"], input=data, text=True).splitlines()
        actual = sp.check_output([tmp / "candidate"], input=data, text=True).splitlines()
    mismatch = [(s, e, a) for s, e, a in zip(inputs, expected, actual, strict=True) if e != a]
    if mismatch:
        raise AssertionError(f"{len(mismatch)} mismatches: {mismatch[:10]}")
    print(f"{len(inputs)} complete ISO calendar inputs matched Chrono 0.4.38 date results or error kind.")


if __name__ == "__main__":
    main()
