"""Two real links, a stock output control and two intentional compiler near misses."""
import argparse
from pathlib import Path
import subprocess
import tempfile

import audit
import compiler
import program
import verify_events as verify
from families import FAMILIES
from roles import HERE, ROOT, p, q, r, require


def unlinked(folder):
    funcs, _ = q.object_row(sorted(folder.glob("hl.node.*.o")))
    return funcs


def stock_sizes(folder):
    """Keep the separate Vec<u8> and short-write implementations when both are emitted."""
    result = {}
    funcs = unlinked(folder)
    for name in ("Fill", "RecordedOrder", "SideInfo"):
        lengths = sorted(len(obj.section(sec)) for key, rows in funcs.items()
                         if "diag.."+name+"$" in key and "9serialize17h" in key for obj, sec in rows)
        require(bool(lengths), "stock serializer")
        result[name] = lengths
    return result


def fill_list(folder):
    """Get the events list via the typed call, even if a variant has a different layout."""
    funcs = unlinked(folder)
    key, = [k for k in funcs if "4diag10fill_batch17h" in k]
    for marker in ("7records3put", "diag..Group"):
        (owner, sec), = funcs[key]
        key, = [p.symbol(owner.symbol(idx)) for _,idx,_ in owner.relocations(sec).values()
                if marker in owner.symbol(idx)]
    (obj, sec), = funcs[key]
    fields = [p.symbol(obj.symbol(idx)) for _,(_,idx,_) in sorted(obj.relocations(sec).items())
              if "15serialize_entry" in obj.symbol(idx)]
    require(len(fields) == 4, "four named fields")
    (obj, part), = funcs[fields[-1]]
    return obj, part


def controls(probe, args, out, verified):
    label = program.link(probe, args, out / "wrong-key", control="name")
    try:
        verify.inspect(label)
    except ValueError as failure:
        require(str(failure).startswith("constant at ") and str(failure).endswith("for 0x91fcae"),
                "changed field key")
    else:
        raise ValueError("wrong block number key survived")
    other = program.link(probe, args, out / "vector", control="vector")
    obj, part = fill_list(other)
    raw = obj.section(part)
    entry = FAMILIES[1].entries[1]
    expected = verified[0][entry][1]["relocations"]
    actual = [(off, kind, add) for off, (kind, _, add) in sorted(obj.relocations(part).items())]
    require(actual == [(v["offset"], v["kind"], v["addend"]) for v in expected], "vector fields")
    wrong = p.compare(raw, r.body(entry), expected)
    diff = wrong["non_relocation_difference_offsets"]
    require(len(raw) == 1183 and len(diff) == 40, "length-preserving vector control")
    print("wrong key rejected, vector length", len(raw), "fixed differences", len(diff))
    return dict(wrong_key="block_numbex", vector_length=len(raw), vector_sha256=r.sha(raw), differences=diff)


def rebuild(out):
    refs = program.references(out)
    # Finish using the unmodified dependencies before preparing the projected ones.
    probe = compiler.q.stream.prepare(out)
    stock = compiler.libraries(out, probe, "stock")+refs
    original = program.link(probe, stock, out / "original", prepared=False, tests=True)
    expected = program.exercise(original)
    sizes = stock_sizes(original)
    print("standard lengths", sizes)
    compiler.integer_calls(probe)
    compiler.prepare(probe)
    args = compiler.libraries(out, probe, "private")+refs
    tests = program.link(probe, args, out / "tests", tests=True)
    outputs = program.exercise(tests)
    require(expected == outputs and len(outputs) == len(FAMILIES), "standard file comparison")
    print("same output files", len(outputs), "bytes", sum(map(len,outputs.values())))
    retained = program.link(probe, args, out / "retained")
    a, b = verify.inspect(tests), verify.inspect(retained)
    evidence = controls(probe, args, out, a)
    return audit.assemble(a, b, outputs, dict(standard=sizes, **evidence))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--repeat", action="store_true")
    args = parser.parse_args()
    (ROOT / "work").mkdir(exist_ok=True)
    subprocess.run(["rustc", "+1.95.0", "-Vv"], check=True)
    subprocess.run(["sha256sum", "-c", "--quiet", HERE / "inputs.sha256"], cwd=ROOT, check=True)
    result = None
    for index in range(1+args.repeat):
        with tempfile.TemporaryDirectory(dir=ROOT / "work") as temp:
            print("clean build", index+1, flush=True)
            current = rebuild(Path(temp))
            require(result is None or result == current, "repeat")
            result = current
    for name, data in zip(("bodies.bin", "records.json"), result, strict=True):
        path = HERE / name
        if args.write:
            path.write_bytes(data)
        require(data == path.read_bytes(), name)
        print(name, len(data), r.sha(data))
    report = audit.replay()
    for rec in report["records"]:
        stats = rec["comparison"]
        print(hex(rec["start"]), stats["bytes"], "raw", stats["raw_equal_bytes"],
              "fixed", stats["equal_non_relocation_bytes"], "operands", len(rec["relocations"]))
    writers = report["writers"]
    print("preserved",len(writers),"writers, bound",sum(len(x["relocations"]) for x in writers),"operands")
    for row in report["outside"]:
        print("support boundary", hex(row["address"]), row["tested"], row["retained"], row["target"])


if __name__ == "__main__":
    main()
