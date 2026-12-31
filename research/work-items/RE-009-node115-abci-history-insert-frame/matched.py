"""RE-009 #3923. Full ELF comparison of the history L1Map insert on node #115."""
import argparse
import json
from pathlib import Path
import runpy
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
prior = runpy.run_path(str(HERE / "verify.py"))
r, VA = prior["r"], prior["VA"]
require, sha = r.require, r.sha
cleanup = HERE.parent / "RE-009-node115-abci-history-entry-cleanup"
unwind = runpy.run_path(str(cleanup / "verify.py"))["unwind"]


def helpers(t, refs, folder):
    """Check the definitions in this build, independently of other registered probes."""
    result = {}
    for ref in refs:
        dest = int(ref["target"], 16)
        if dest not in prior["CALLS"] or ref["target"] in result:
            continue
        name = ref["symbol"].removeprefix(".text.")
        (_, _, code, fields), = [u for u in r.functions(folder, name) if u[1] == name]
        native = t.body(dest)
        item = dict(source_length=len(code), target_length=len(native),
                    source_sha256=sha(code), target_sha256=sha(native))
        if len(native) == len(code):
            require(dest == 0x24CAB80 and not fields and code == native, ref)
            item["raw_equal"] = True
        result[ref["target"]] = item
        print(ref["target"], "object / node", len(code), len(native))
    require(len(result) == 9, "direct callees")
    return result


def check(t, body, native, fields, folder):
    require(len(body) == len(native) == 1279, "extent")
    refs = prior["bindings"](t, native, fields, folder)
    rel = [f for f, _, _ in fields]
    require([f["offset"] for f in rel] == [ref["target_offset"] for ref in refs], "RELA sites")
    metrics = r.compare(body, native, rel)
    require(metrics["relocation_qualified"] and metrics["non_relocation_bytes"] == 1195,
            "outside RELA")
    return refs, rel, metrics


def audit(root, write):
    t = r.Target()
    native = t.body(VA)
    print("RE-009 #3923 node #115", sha(t.data))
    caller = next(i for i in t.disassemble(0x2754C70, t.body(0x2754C70)) if i.address == 0x2754DAF)
    require(caller.mnemonic == "call" and caller.operands[0].imm == VA, "history caller")
    build = prior["build"]
    unit, folder = build(root / "first", vacant=HERE / "vacant.rs")
    second, _ = build(root / "second", vacant=HERE / "vacant.rs")
    require(unit[1:] == second[1:], "two builds")
    obj, sym, body, fields = unit
    refs, rel, metrics = check(t, body, native, fields, folder)
    print(hex(VA), "two builds", sha(body), "node", sha(native))
    print("raw", metrics["raw_equal_bytes"], "/", len(body), "outside RELA",
          metrics["equal_non_relocation_bytes"], "/", metrics["non_relocation_bytes"])
    print("RELA offsets", [f["offset"] for f in rel])
    calls = helpers(t, refs, folder)
    frames = unwind(t, VA, obj, sym, lsda_size=76, fde_nops=4)
    print("CFI match, 76-byte LSDA match at", frames["lsda"])
    wrong, _ = build(root / "threshold", 62, vacant=HERE / "vacant.rs")
    require(len(wrong[2]) == len(body), "threshold length")
    boundary = r.compare(wrong[2], native, [f for f, _, _ in wrong[3]])
    require(not boundary["relocation_qualified"], "62/31 accepted")
    print("62/31 rejected at", [hex(VA + i) for i in boundary["non_relocation_difference_offsets"]])
    # The comparison alone masks a redirected call. Recompute each destination.
    for offset in [0, 0x2DBE691 - VA + 2, *[f["offset"] for f in rel]]:
        altered = bytearray(native)
        altered[offset] ^= 1
        try:
            check(t, body, bytes(altered), fields, folder)
        except (KeyError, ValueError):
            continue
        raise ValueError(f"accepted changed byte {hex(VA + offset)}")
    print("opcode, branch and 21 displacement changes independently rejected")
    data = dict(target_sha256=sha(t.data), start=VA, end=VA + len(native), caller=caller.bytes.hex(),
                source_symbol=sym, source_length=len(body), source_body_sha256=sha(body),
                target_body_sha256=sha(native), relocations=rel, comparison=metrics, references=refs,
                unwind=frames, helpers=calls, threshold_control=boundary)
    for name, payload in (("matched.bin", body), ("matched.json", (json.dumps(data, indent=2, sort_keys=True)+"\n").encode())):
        if write:
            (HERE / name).write_bytes(payload)
        require((HERE / name).read_bytes() == payload, name)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    (r.ROOT / "work").mkdir(exist_ok=True)
    with TemporaryDirectory(dir=r.ROOT / "work") as directory:
        audit(Path(directory), parser.parse_args().write)
