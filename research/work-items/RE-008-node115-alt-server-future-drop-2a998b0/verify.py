"""RE-008. Rebuild the drop of the server future 0x2a998b0 and compare its whole FDE outside relocation fields.

    verify.py            two fresh offline builds (empty CARGO_HOME) must give rebuilt.hex and records.json again
    verify.py --write    the same, and store the results
    verify.py --self-test  replay the stored body and reject corrupted bodies, extents and destinations (no build)
"""
from concurrent.futures import ThreadPoolExecutor
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("lock_records", HERE.parent / "RE-008-node115-alt-lock-records-5a8bec0/verify.py")
lock_records = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(lock_records)
from verify import Object, Target, SHA, ROOT, check, sha

find, replay, self_test = lock_records.find, lock_records.replay, lock_records.self_test
PLT32, GOTPCREL = 4, 9
START, SIZE, ROLE = 0x2a998b0, 1651, "drop_in_place of a server future { three TcpStreams, seven shared handles or records, permit, three inner futures }"
# GOT slot: the function its relative relocation names in #115.
SLOTS = {0x64df4c0: 0x1680cab, 0x64e21f8: 0x5ce88c0, 0x64e6f20: 0x5a8ca60, 0x64e6f38: 0x5a8df90, 0x64e6f40: 0x5a8ddb0,
         0x64e7208: 0x5a8c110, 0x64e7258: 0x5a8e800, 0x64e7260: 0x5a8e320}
SLOT_OF = {function: slot for slot, function in SLOTS.items()}
CLOSE = 0x64dfe78  # GOT slot of the imported libc function `close`
NAMED = {"panic_in_cleanup": 0x64df4c0, "close": CLOSE, "_Unwind_Resume": 0x63f0a50}
CALLERS = (0x2a910ad, 0x2af3d88)
# Three separate guards instead of one `Joined` value: the cleanup calls then share one panic_in_cleanup block.
CONTROL = ("drop(at::<Joined, 0x430>(p));",
           "{ let _c: At<Inner, 0x7b0> = at(p); let _b: At<Inner, 0x5f0> = at(p); let _a: At<Inner, 0x430> = at(p); }")


def _strict_object_pairs_220_0034(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def build(edit=None):
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        tmp = Path(tmp)
        crate = tmp / "crate"
        shutil.copytree(HERE, crate, ignore=shutil.ignore_patterns("target", "__pycache__"))
        if edit:
            path = crate / "src/main.rs"
            text = path.read_text()
            check(text.count(edit[0]) == 1, "control edit")
            path.write_text(text.replace(*edit))
        (tmp / "home").mkdir()
        env = dict(os.environ, CARGO_HOME=str(tmp / "home"), CARGO_TARGET_DIR=str(tmp / "target"), CARGO_INCREMENTAL="0",
                   CARGO_BUILD_JOBS="4", RUSTFLAGS="-Csave-temps -Clink-arg=-Wl,--unresolved-symbols=ignore-all")
        subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "--quiet", "--manifest-path",
                        str(crate / "Cargo.toml")], check=True, env=env, stderr=subprocess.DEVNULL)
        blobs = [p.read_bytes() for p in sorted((tmp / "target/release/deps").glob("server_future-*.rcgu.o"))]
        return [Object(b) for b in blobs if b[:4] == b"\x7fELF"]


def destination(symbol):
    """The stand-ins of main.rs carry the #115 address of the function they replace."""
    match = re.search(r"(drop|slow)_([0-9a-f]{7})(17h|$)", symbol)
    if match:
        address = int(match[2], 16)
        return match[0].split("17h")[0], address if match[1] == "drop" else SLOT_OF[address]
    names = [name for name in NAMED if name in symbol]
    check(len(names) == 1, symbol)
    return names[0], NAMED[names[0]]


def analyze(target, objects):
    actual = target.body(START)
    check(len(actual) == SIZE, ("whole FDE", len(actual), SIZE))
    obj, symbol, index = find(objects, "^drop_2a998b0$", SIZE)
    body, fields, sites = obj.body(index), [], []
    for off, typ, add, sym, *_ in obj.relocs(index):
        name, dest = destination(sym)
        kind = GOTPCREL if dest in SLOTS or dest == CLOSE else PLT32
        check(typ == kind and add == -4 and body[off:off + 4] == bytes(4), (hex(off), sym, typ))
        fields.append(dict(offset=off, type=typ, addend=add, width=4))
        sites.append(dict(role=name, destination=dest))
    record = dict(start=START, end=START + SIZE, role=ROLE, symbol=symbol, source_offset=0, source_body_sha256=sha(body),
                  target_body_sha256=sha(actual), relocations=fields, sites=sites)
    return replay(target, record, body), body


def facts(target):
    for slot, dest in SLOTS.items():
        check(target.relative[slot] == dest, f"slot {slot:#x}")
    from elftools.elf.elffile import ELFFile
    with (ROOT / "artifacts/node/115/hl-node").open("rb") as stream:
        elf = ELFFile(stream)
        names = elf.get_section_by_name(".dynsym")
        found = [names.get_symbol(r["r_info_sym"]).name for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
                 if r["r_offset"] == CLOSE]
    check(found == ["close"], ("close slot", found))
    for site in CALLERS:
        code = target.read(".text", site, 5)
        check(code[0] in (0xE8, 0xE9) and site + 5 + struct.unpack("<i", code[1:])[0] == START, f"caller {site:#x}")
    return dict(got={hex(k): hex(v) for k, v in SLOTS.items()} | {hex(CLOSE): "close"}, direct_callers=[hex(s) for s in CALLERS])


def main():
    (ROOT / "work").mkdir(exist_ok=True)
    target = Target()
    known = facts(target)
    if sys.argv[1:] != ["--self-test"]:
        with ThreadPoolExecutor(3) as pool:
            one, two, changed = pool.map(build, (None, None, CONTROL))
        record, code = analyze(target, one)
        check((record, code) == analyze(target, two), "two fresh builds")
        obj, _, index = find(changed, "^drop_2a998b0$")
        mutated = len(obj.body(index))
        check(mutated != SIZE, "source control must differ")
        doc = dict(target_sha256=SHA, source_sha256={f: sha((HERE / f).read_bytes()) for f in ("Cargo.toml", "Cargo.lock", "src/main.rs")},
                   **known, control=dict(edit=list(CONTROL), mutated_size=mutated, target_size=SIZE), records=[record])
        for name, text in (("records.json", json.dumps(doc, indent=1)), ("rebuilt.hex", code.hex())):
            if sys.argv[1:] == ["--write"]:
                (HERE / name).write_text(text + "\n")
            check((HERE / name).read_text() == text + "\n", name)
        print("two fresh offline builds agree; the source control differs")
    doc = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_220_0034)
    flips = self_test(target, doc, bytes.fromhex((HERE / "rebuilt.hex").read_text()))
    c = doc["records"][0]["comparison"]
    print(f"PASS {START:#x} {c['bytes']} bytes, {c['raw_equal_bytes']} raw-equal, {len(doc['records'][0]['relocations'])} fields, "
          f"0 non-relocation differences, {flips} byte flips rejected")


if __name__ == "__main__":
    main()
