"""Rebuild independent JSON controls and reproduce placed function evidence."""
import argparse
from pathlib import Path
import subprocess
import tempfile

import audit
import compiler
import program
import verify_lines
from roles import HERE, ROOT, EARLY, RESPONSE, q, r, p, require


def named(folder, tag):
    funcs, _ = q.object_row(sorted(folder.glob("hl.node.*.o")))
    key, = [k for k in funcs if "diag.."+tag in k and "9serialize17h" in k]
    (obj, part), = funcs[key]
    return funcs, obj, part


def stock_sizes(folder):
    funcs, obj, section = named(folder, "Quorum")
    quorum = obj.section(section)
    entries = []
    for off in (77, 114):
        kind, i, add = obj.relocations(section)[off]
        key = p.symbol(obj.symbol(i))
        require((kind, add) == (4, -4) and "15serialize_entry" in key, "standard field call")
        (owner, part), = funcs[key]
        entries.append(len(owner.section(part)))
    _, owner, n = named(folder, "Response")
    reply = owner.section(n)
    require((len(quorum), entries, len(reply)) == (281, [396, 430], 769), "stock extents")
    print("standard field lengths", entries, "response", len(reply), "vs", len(r.body(RESPONSE)))
    return dict(quorum=len(quorum), fields=entries, response=len(reply))


def wrong_label(folder, correct):
    _, obj, section = named(folder, "Quorum")
    raw = obj.section(section)
    require(raw == correct and len(raw) == len(r.body(EARLY)), "control text unchanged")
    try:
        verify_lines.inspect(folder)
    except ValueError as error:
        if str(error) != "constant":
            raise
        print("wrong digest key rejected despite identical", len(raw), "byte serializer")
    else:
        raise ValueError("wrong key accepted")


def rebuild(out):
    extra = program.references(out)
    probe = compiler.q.stream.prepare(out)
    libs = compiler.libraries(out, probe, "stock")
    original = program.link(probe, libs, out / "stock", extra, prepared=False)
    expected = program.exercise(original)
    lengths = stock_sizes(original)
    compiler.integer_calls(probe)
    compiler.prepare(probe)
    libs = compiler.libraries(out, probe, "private")
    tests = program.link(probe, libs, out / "tests", extra)
    outputs = program.exercise(tests)
    require(outputs == expected, "standard outputs")
    retained = program.link(probe, libs, out / "retained")
    a = verify_lines.inspect(tests)
    require(a == verify_lines.inspect(retained), "test and retained evidence")
    bad = program.link(probe, libs, out / "wrong", wrong=True)
    wrong_label(bad, a[0][EARLY][0])
    return audit.assemble(a, outputs, lengths)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--repeat", action="store_true")
    args = parser.parse_args()
    (ROOT / "work").mkdir(exist_ok=True)
    subprocess.run(["rustc", "+1.95.0", "-Vv"], check=True)
    subprocess.run(["sha256sum", "--quiet", "-c", HERE / "inputs.sha256"], cwd=ROOT, check=True)
    result = None
    for index in range(1+args.repeat):
        with tempfile.TemporaryDirectory(dir=ROOT / "work") as name:
            print("clean build", index+1, flush=True)
            current = rebuild(Path(name))
            require(result is None or current == result, "two clean builds")
            result = current
    for name, value in zip(("records.json", "bodies.bin"), result, strict=True):
        dest = HERE / name
        if args.write:
            dest.write_bytes(value)
        require(value == dest.read_bytes(), name)
        print(name, len(value), r.sha(value))
    evidence = audit.replay()
    for row in evidence["records"]:
        stats = row["comparison"]
        print(hex(row["start"]), stats["bytes"], "raw", stats["raw_equal_bytes"], "fixed",
              stats["equal_non_relocation_bytes"], "operands", len(row["relocations"]))
    for root in evidence["writers"]:
        print(hex(root["start"]), "+79", hex(root["relocations"][0]["destination"]),
              "previous raw", root["comparison"]["raw_equal_bytes"], "placed", 388)
    for item in evidence["outside"]:
        print("outside", hex(item["address"]), item["object_lengths"], item["target_length"])


if __name__ == "__main__":
    main()
