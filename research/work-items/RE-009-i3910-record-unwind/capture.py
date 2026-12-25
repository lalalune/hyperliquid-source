"""Export compiler sections with no node image or previous placement as input."""
from contextlib import ExitStack
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path("research/work-items/RE-009-i3910-snapshot-placement").resolve()))
import replay as probe

HERE = Path(__file__).resolve().parent
check = probe.check


def sections(body):
    obj = body.obj
    rels = list(obj.rels(".eh_frame"))
    data = obj.get(".eh_frame")
    text = ".text." + body.name
    f, = [p - 8 for p, _, sym, _ in rels if sym == text]
    c = f + 4 - struct.unpack_from("<I", data, f + 4)[0]
    cie, fde = probe.frame.record(data, c), probe.frame.record(data, f)
    actual = [r for r in rels if c <= r[0] < c + len(cie) or f <= r[0] < f + len(fde)]
    expected = [(f + 8, 2, text, 0)]
    if body.lsda:
        expected.insert(0, (c + 19, 2, probe.frame.DW, 0))
        expected.append((f + 17, 2, ".gcc_except_table." + body.name, 0))
        check(list(obj.rels(".data." + probe.frame.DW)) == [(0, 1, "rust_eh_personality", 0)],
              "compiler personality")
    check(expected == actual, "compiler frame relocations")
    result = dict(cie=cie.hex(), fde=fde.hex(), table=body.lsda.hex(), size=len(body.raw))
    if len(body.raw) == 297:
        result.update(code=body.raw.hex(), fields=[(p, kind, add, probe.role(symbol))
                                                    for p, kind, symbol, add in body.rels])
        check(all(body.raw[p:p + 4] == bytes(4) for p, *_ in body.rels), "unplaced calls")
    return result


def main():
    version = subprocess.check_output(["rustc", "+1.95.0", "-Vv"], text=True)
    check("commit-hash: 59807616e1fa2540724bfbac14d7976d7e4a3860" in version and
          "host: x86_64-unknown-linux-gnu" in version, "pinned compiler")
    print(version.rstrip())
    with ExitStack() as stack:
        def build():
            folder = Path(stack.enter_context(tempfile.TemporaryDirectory(dir="work")))
            return probe.build(folder)
        first = build()
        check(first == build(), "two independent builds differ")
        templates = probe.extract(first)
        records = {key: sections(value) for key, value in templates.items()}
    print(len(first), "matching ET_REL files and", len(records), "models")
    out = (json.dumps(records, indent=2, sort_keys=True) + "\n").encode()
    path = HERE / "sections.json"
    if sys.argv[1:] == ["--write"]:
        path.write_bytes(out)
    check(out == path.read_bytes(), "compiler sections changed")
    print(probe.digest(out), path.name)


if __name__ == "__main__":
    main()
