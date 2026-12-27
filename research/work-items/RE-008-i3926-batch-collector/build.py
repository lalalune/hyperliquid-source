"""Rebuild the owned iterator and run independent synthetic tests only."""
from pathlib import Path
import json
import os
import shutil
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ITEMS = HERE.parent
RUST = ["rustc", "+1.95.0", "--edition=2021", "-O", "-Coverflow-checks=yes"]
TARGET = ["--target=x86_64-unknown-linux-gnu", "-Cembed-bitcode=yes"]


def types(work, cross):
    source = ITEMS / "RE-008-i3926-peer-conversion/types.rs"
    subprocess.run([*RUST, *(TARGET if cross else []), "--crate-type=rlib", "--crate-name=types", source],
                   cwd=work, check=True)


def read_section(obj, sec):
    fields = []
    for pos, (kind, idx, addend) in sorted(obj.relocations(sec).items()):
        fields.append(dict(offset=pos, kind=kind, addend=addend, symbol=obj.symbol(idx).split("17h")[0]))
    frame = json.loads(json.dumps(obj.frame(sec, 0), default=bytes.hex))
    return obj.section(sec), dict(fields=fields, frame=frame)


def extract(obj, sec):
    body, meta = read_section(obj, sec)
    helpers = {}
    for _, idx, _ in obj.relocations(sec).values():
        symbol = obj.symbol(idx)
        for role, name in (("drop_in_place$LT$alloc..vec..Vec$LT$$LP$", "rows"),
                           ("drop_in_place$LT$types..Signed", "block"), ("InPlaceDrop", "guard")):
            if role not in symbol:
                continue
            _, _, child, pos, _ = obj.syms[idx]
            if not child or pos or not any(s == child and start == 0 and size == len(obj.section(child))
                                           for _, s, start, size in obj.functions()):
                raise ValueError("child extent")
            raw, info = read_section(obj, child)
            helpers[name] = dict(body=raw.hex(), **info)
    return body, dict(helpers=helpers, **meta)


def objects(uc):
    with tempfile.TemporaryDirectory() as name:
        work = Path(name)
        types(work, True)
        source = (HERE / "probe.rs").read_text()
        if source.count(" || known(s, id)") != 1:
            raise ValueError("lookup control")
        for variant, text in (("both", source), ("once", source.replace(" || known(s, id)", ""))):
            folder = work / variant
            folder.mkdir()
            (folder / "probe.rs").write_text(text)
            shutil.copyfile(ITEMS / "RE-010-i3924-ad23-liquidate-handlers/allocator.rs", folder / "allocator.rs")
            subprocess.run([*RUST, *TARGET, "-Clto=thin", "-Csave-temps", "-Ccodegen-units=5",
                            "--emit=obj", "--crate-type=bin", "--extern", "types=../libtypes.rlib",
                            "probe.rs"], cwd=folder, check=True)
            hits = []
            for path in folder.glob("*.o"):
                obj = uc.Object(path.read_bytes())
                for names, sec, pos, size in obj.functions():
                    if not any("into_iter..IntoIter" in s and "8try_fold17" in s for s in names):
                        continue
                    if not any("5admit" in obj.symbol(i) for _, i, _ in obj.relocations(sec).values()):
                        continue
                    if pos or size != len(obj.section(sec)):
                        raise ValueError("incomplete symbol")
                    hits.append(extract(obj, sec) if variant == "both" else read_section(obj, sec))
            result, = hits
            yield result


def test_model(fixtures, expected):
    with tempfile.TemporaryDirectory() as name:
        work = Path(name)
        types(work, False)
        cases = work / "cases.bin"
        stats = fixtures.export(cases)
        if stats != expected:
            raise ValueError("case counts")
        subprocess.run([*RUST, "--test", "--extern", "types=libtypes.rlib", HERE / "probe.rs",
                        "-o", "synthetic"], cwd=work, check=True)
        subprocess.run([work / "synthetic", "--test-threads=1"], cwd=work, check=True,
                       env=dict(os.environ, BATCH_CASES=str(cases)))
