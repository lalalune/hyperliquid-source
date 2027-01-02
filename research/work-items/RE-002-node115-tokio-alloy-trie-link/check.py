"""Compare ten linked sections from the RE-002 genesis probe with Linux node #115."""
import argparse
from collections import Counter
import json
from pathlib import Path
import re

from infer import HERE, TARGET, ROLES, infer, vt
from project import link


def release_control(t, folder, out, row):
    objs = vt.objects(sorted(folder.glob("*.o")), lambda x: 1 if ROLES["storage"] in x else None)
    (m, code), = objs
    assert vt.digest(code) == "3f065262126349cbb5ec4bc39ee0c5b8f49a8e6fd312c30a53a00edf228be873"
    assert vt.bare(m["relocations"]) == vt.bare(row["fields"])
    for x, y in zip(m["relocations"], row["fields"], strict=True):
        def base(n):
            return re.sub(r"17h[0-9a-f]{16}E", "", n["symbol"])
        assert base(x) == base(y)
    (control,), _ = link(out / "release", [row], [code])
    comparison = vt.compare(control, t.body(row["start"]), [])
    assert comparison["raw_difference_offsets"] == list(range(1435, 1452))
    return control, comparison


def verify(folder, out):
    t = vt.Image(Path("artifacts/node/115/hl-node"), TARGET)
    plan, sources, refs = infer(t, folder / "spare")
    out.mkdir(parents=True, exist_ok=False)
    linked, shifted = link(out / "spare", plan, sources)
    storage, = [r for r in plan if r["role"] == "storage"]
    assert storage["input_sha256"] == "bb4250f00873bd607764c2b971cf95224c7da8aa3bd9a84cd58cf67b5a4b64bb"
    control, stock = release_control(t, folder / "release", out, storage)
    print("Released writer after link", stock["raw_equal_bytes"], "/", stock["bytes"])
    total = raw = 0
    kinds = Counter()
    for row, source, code, bad in zip(plan, sources, linked, shifted, strict=True):
        start = row["start"]
        native = t.body(start)
        assert len(code) == len(native) == t.frames[start] - start
        before = vt.compare(source, native, vt.bare(row["fields"]))
        after = vt.compare(code, native, [])
        assert before["relocation_qualified"] and not before["raw_equal"]
        assert after["raw_equal"] and after["relocation_bytes"] == 0
        assert all(t.read(t.text, start+shift, len(code)) != code for shift in (-1, 1))
        # Strict equality rejects a flip at each position, including every operand byte.
        for i in range(len(code)):
            altered = bytearray(code)
            altered[i] ^= 1
            assert altered != native
        for f in row["fields"]:
            p = f["offset"]
            assert bad[p:p+4] != native[p:p+4]
            kinds[f["kind"]] += 1
        row.update(offset=total, output_sha256=vt.digest(code), before=before, after=after,
                   shifted=vt.compare(bad, native, []))
        raw += before["raw_equal_bytes"]
        total += len(code)
        print(hex(start), row["role"], before["raw_equal_bytes"], "->", len(code), "exact",
              len(row["fields"]), "fields")
    assert (len(plan), raw, total, sum(kinds.values())) == (10, 7923, 8285, 101)
    print("Original", raw, "linked", total, "/", total, "no exclusions")
    print("RELA types", sorted(kinds.items()), "same candidates under 00 and ff")
    print("Rejected", total, "byte flips,", len(plan)*2, "shifted starts,", sum(kinds.values()),
          "shifted link operands")
    report = dict(target_sha256=TARGET, placements=refs, functions=plan, control=stock,
                  byte_flips=total, shifted_starts=len(plan)*2, shifted_fields=sum(kinds.values()))
    return {"input.bin": b"".join(sources), "linked.bin": b"".join(linked),
            "stock-linked.bin": control, "links.json": json.dumps(report, indent=2, sort_keys=True).encode() + b"\n"}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("objects", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    for name, data in verify(args.objects, args.output).items():
        if args.write:
            (HERE / name).write_bytes(data)
        assert (HERE / name).read_bytes() == data, name
        print(vt.digest(data), name)
