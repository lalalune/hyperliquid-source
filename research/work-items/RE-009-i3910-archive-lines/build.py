"""Reproduce the archive rows and the placement controls from an offline checkout."""
import argparse
from pathlib import Path
import subprocess
import tempfile

import audit
import compiler
import program
import verify_arc
from roles import BLOCK, CLOSE, HERE, LOOKUP, ROOT, q, require, r

READER = ROOT / "src/node115-db/archive-block"


def consumer(out, live):
    """Use the project's real wire definitions and the independently built serde_json."""
    target = out / "consumer"
    subprocess.run(["cargo", "+1.95.0", "test", "--message-format=short", "--offline", "--locked",
                    "--manifest-path", READER / "Cargo.toml", "--target-dir", target,
                    "--test", "envelope", "--test", "payload", "--test", "binary_payload",
                    "--test", "variant_bytes", "--", "--test-threads=1"], cwd=out, check=True)
    deps = target / "debug/deps"
    args = ["-Ldependency="+str(deps)]
    for name in ("node115_archive_block", "serde_json", "alloy_primitives"):
        lib, = deps.glob("lib"+name+"-*.rlib")
        args.extend(["--extern", name+"="+str(lib)])
    exe = out / "read-back"
    subprocess.run(["rustc", "+1.95.0", "--edition=2024", *args, HERE / "read_back.rs",
                    "-o", exe], cwd=out, check=True)
    subprocess.run([exe, live], cwd=out, check=True)


def focused(live, marker):
    funcs, _ = q.object_row(sorted(live.glob("hl.payload.*.o")))
    key, = [k for k in funcs if marker in k and ("9serialize17h" in k or "14archive_finish17h" in k)]
    (obj,sec), = funcs[key]
    return obj.section(sec)


def controls(out, probe, args, reference):
    normal = program.link(probe, args, out / "alias", alias=False, tests=False)
    altered = program.link(probe, args, out / "key", renamed=True, tests=False)
    results = []
    for a, marker, expected in ((LOOKUP,"payload..Lookup$",284), (BLOCK,"payload..Archive$",358),
                                (CLOSE,"14archive_finish17h",75)):
        data = focused(normal, marker)
        require(len(data) == expected != len(r.body(a)), "ordinary alias control")
        results.append(dict(start=a, source_length=len(data), source_body_sha256=r.sha(data)))
    require(focused(altered, "payload..Lookup$") == reference[0][LOOKUP][0], "control code")
    try:
        verify_arc.inspect(altered)
    except ValueError as error:
        require(str(error) == "constant at 0x5b57620+55 for 0x93e70c", "control label")
    else:
        raise ValueError("changed lookup label accepted")
    print("control lengths", [item["source_length"] for item in results],
          "wrong name rejected at +55 despite identical code")
    return dict(ordinary_alias=results, name="blockNumbeX")


def rebuild(out):
    libs = program.references(out)
    probe = compiler.q.stream.prepare(out)
    normal = compiler.libraries(out, probe, "stock")+libs
    first = program.link(probe, normal, out / "ordinary", projected=False)
    output = program.exercise(first)
    compiler.integer_calls(probe)
    compiler.prepare(probe)
    special = compiler.libraries(out, probe, "private")+libs
    tested = program.link(probe, special, out / "tested")
    data = program.exercise(tested)
    require(output == data and all(v.count(b"\n") == 261 for v in data.values()), "stock comparisons")
    print("files agree", len(data), sum(map(len,data.values())), "bytes")
    consumer(out, tested)
    retained = program.link(probe, special, out / "retained", tests=False)
    evidence = verify_arc.inspect(tested)
    require(verify_arc.inspect(retained) == evidence,"separate links")
    return audit.assemble(evidence,data,controls(out,probe,special,evidence))


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--repeat", action="store_true")
    args = parser.parse_args()
    (ROOT / "work").mkdir(exist_ok=True)
    subprocess.run(["rustc", "+1.95.0", "-Vv"], check=True)
    subprocess.run(["sha256sum", "--quiet", "-c", HERE / "inputs.sha256"], cwd=ROOT, check=True)
    result = None
    for iteration in range(1+args.repeat):
        with tempfile.TemporaryDirectory(dir=ROOT / "work") as path:
            print("build",iteration+1,flush=True)
            current = rebuild(Path(path))
            require(result is None or result == current, "clean rebuild")
            result = current
    for key,data in zip(("bodies.bin","records.json"), result, strict=True):
        f = HERE / key
        if args.write:
            f.write_bytes(data)
        require(f.read_bytes() == data,key)
        print(key,len(data),r.sha(data))
    for row in audit.static()["writers"]:
        print(hex(row["start"]), "raw",row["comparison"]["raw_equal_bytes"],
              "extent",row["end"]-row["start"],"bindings",len(row["relocations"]))


if __name__ == "__main__":
    main()
