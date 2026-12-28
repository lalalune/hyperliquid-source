"""RE-007 static replay of the margin ID search at 0x4556c50."""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, digest, require
from elf_index import sections
from fde_extents import eh_frame_records

NODE = "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x4556c50, 0x4556d6b
CALL = 0x3c4322c
BUILD = ["rustc", "+1.95.0", "--edition=2021", "--crate-type=lib",
         "-C", "opt-level=3", "-C", "overflow-checks=on", "--emit=obj",
         str((HERE / "probe.rs").relative_to(ROOT))]


def section(obj, row):
    return obj[row["offset"]:row["offset"] + row["size"]]


def build():
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run([*BUILD, "-o", Path(tmp) / "probe"], cwd=ROOT, check=True)
        path = Path(tmp) / "probe"
        obj = path.read_bytes()
        symbols = subprocess.check_output(["readelf", "-Ws", path], text=True)
    names = {int(line.split()[0][:-1]): line.split() for line in symbols.splitlines()
             if line.lstrip()[:1].isdigit()}
    secs = {s["name"]: s for s in sections(obj)}
    name, = [s for s in secs if s.startswith(".text.") and "16binary_search_by17h" in s]
    code = section(obj, secs[name])
    sym, = [row for row in names.values() if row[-1] == name[6:]]
    require(sym[3] == "FUNC" and int(sym[1], 16) == 0 and int(sym[2]) == len(code),
            "symbol extent")
    frames = section(obj, secs[".eh_frame"])
    rel = struct.iter_unpack("<QQq", section(obj, secs[".rela.eh_frame"]))
    pc, = [off for off, info, a in rel if names[info >> 32][-1] == name
           and a == 0 and info & 0xffffffff == 2]
    require(struct.unpack_from("<I", frames, pc + 4)[0] == len(code), "source FDE")
    require(".rela" + name not in secs and ".rel" + name not in secs, "source relocations")
    return code, sym[-1], pc


def check(code, target, call):
    require(call[0] == 0xe8 and CALL + 5 + struct.unpack("<i", call[1:])[0] == START,
            "resolver destination")
    result = compare(code, target, [])
    require(result["raw_equal"], "different search bytes")
    return result


def measure():
    image = (ROOT / NODE).read_bytes()
    require(digest(image) == SHA, "wrong target")
    text, = [s for s in sections(image) if s["name"] == ".text"]
    fdes = eh_frame_records(image)[1]
    fde, = [r for r in fdes if r["start"] == START]
    caller, = [r for r in fdes if r["start"] == 0x3c43150]
    require(fde["end"] == END and caller["end"] == 0x3c432f4 and
            text["address"] <= caller["start"] <= CALL < caller["end"] < START and
            END <= text["address"] + text["size"], "target FDEs")
    delta = text["offset"] - text["address"]
    target = image[START + delta:END + delta]
    call = image[CALL + delta:CALL + delta + 5]
    previous = json.loads((HERE.parent / "RE-007-node115-margin-resolver" /
                           "records.json").read_text(encoding="utf-8"))
    prior = previous["uncredited_search"]
    require(previous["target_sha256"] == SHA and prior["fde"] == fde and
            prior["target_sha256"] == digest(target), "uncredited resolver helper")
    compiler = subprocess.check_output(["rustc", "+1.95.0", "-Vv"], text=True)
    require(compiler.startswith("rustc 1.95.0 ") and "LLVM version: 22.1.2" in compiler
            and "host: x86_64-unknown-linux-gnu" in compiler, "compiler")
    code, symbol, pc = build()
    require((code, symbol, pc) == build(), "rebuild drift")
    result = check(code, target, call)
    rejected = []
    for label, src, dest in [
        ("short body", code[:-1], call),
        ("wrap equality branch", code[:65] + bytes([code[65] ^ 1]) + code[66:], call),
        ("wrong return", code[:-1] + bytes([code[-1] ^ 1]), call),
        ("redirected search", code, call[:1] + bytes([call[1] ^ 1]) + call[2:]),
    ]:
        try:
            check(src, target, dest)
        except ValueError:
            rejected.append(label)
        else:
            raise ValueError(f"accepted {label}")
    record = dict(start=START, end=END, fde=fde, file_offset=START+delta,
                  source_body_sha256=digest(code), target_body_sha256=digest(target),
                  symbol=symbol, source_fde_pc_offset=pc, relocations=[],
                  caller=caller, call=CALL, call_hex=call.hex(), rejected=rejected, **result)
    sources = [BUILD[-1], "src/clearinghouse/src/margin_tiers.rs",
               "src/clearinghouse/src/margin_resolver.rs", "src/clearinghouse/tests/margin_search.rs"]
    return code, dict(work_item=HERE.name, target=NODE, target_sha256=SHA,
                      compiler=compiler, build=BUILD, previous_wrapper=prior,
                      sources={p: digest((ROOT / p).read_bytes()) for p in sources},
                      records=[record])


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    code, records = measure()
    for name, content in [("source.hex", code.hex() + "\n"),
                          ("records.json", json.dumps(records, indent=2) + "\n")]:
        if args.write:
            (HERE / name).write_text(content, encoding="utf-8")
        require((HERE / name).read_text(encoding="utf-8") == content, f"{name} drift")
    print(HERE.name, SHA, "two builds, 283/283 raw bytes, four corruptions rejected")
