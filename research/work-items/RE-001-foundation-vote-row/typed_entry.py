"""Recompile the entry with the key and pair used in the drop probe, without a second registration."""
import importlib.util
import io
from pathlib import Path
import subprocess
import sys
import tempfile
from elftools.elf.elffile import ELFFile
from census import BASE, MAP, ORDER, PACKET, ROOT, sha

ENTRY = PACKET.parent / "RE-001-foundation-vote-entry"
sys.path.insert(0, str(ROOT / "tools"))
from fde_extents import eh_frame_records

spec = importlib.util.spec_from_file_location("entry_check", ENTRY / "census.py")
check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check)


def source():
    # Keep the entry methods untouched. Only substitute the type declarations and
    # rewrite relative Rust module paths for compilation in a scratch directory.
    vote = (ENTRY / "vote.rs").read_text().split("#[cfg(test)]")[0]
    row = (PACKET / "row.rs").read_text()
    types = row[row.index("#[path"):row.index("pub type Row")]
    types = types.replace("pub struct Pair", "#[derive(Default)]\npub struct Pair")
    start = vote.index('#[path = "../../../src/')
    code = vote[:start] + types + vote[vote.index("#[unsafe(no_mangle)]"):]
    return code.replace('path = "../', 'path = "../../research/work-items/').replace(
        "#![allow(dead_code)]", "#![allow(dead_code, non_camel_case_types, non_snake_case)]")


def run():
    if not (__debug__ and ROOT == Path.cwd()):
        raise AssertionError()
    image = check.NODE.read_bytes()
    if not (sha(image) == check.SHA):
        raise AssertionError()
    print("RE-001 typed 0x2421da0", check.SHA)
    frames = {f["start"]: f for f in eh_frame_records(image)[1]}
    for p in (ENTRY / "vote.rs", ENTRY / "census.py", BASE, MAP, ORDER / "src/action.rs"):
        print(p, sha(p.read_bytes()))
    code = source()
    print("generated typedvote.rs", sha(code.encode()))
    expected = (ENTRY / "bodies.bin").read_bytes()
    if not (sha(expected) == "e42b833c85c402c169ea23626194b978faa64c8f0f9946223b77a52782de269c"):
        raise AssertionError()
    for units in (4, 5, 5):
        with tempfile.TemporaryDirectory(dir="work") as tmp:
            folder = Path(tmp)
            src = folder / "typedvote.rs"
            src.write_text(code)
            lib = folder / "libbase_types.rlib"
            path = folder / "../../research/work-items/RE-001-node115-foundation-l1map-insert-inlined/src"
            common = ["rustc", "+1.95.0", "--edition=2024", "--target=x86_64-unknown-linux-gnu", "-Copt-level=3"]
            commands = [
                [*common, "--crate-type=rlib", "--crate-name=base_types", str(BASE), "-o", str(lib)],
                [*common, "--crate-type=lib", "-Coverflow-checks=yes", "-Crelocation-model=pie",
                 f"-Ccodegen-units={units}", "--emit=obj", str(src), "--extern", f"base_types={lib}",
                 f"--remap-path-prefix={path}=base/src", "--out-dir", tmp]]
            for args in commands:
                print(" ".join(args).replace(tmp, "<scratch>"))
                subprocess.run(args, check=True)
            objects = [ELFFile(io.BytesIO(p.read_bytes())) for p in folder.glob("*.o")]
            obj, = [o for o in objects if o.get_section_by_name(".text.default_vote")]
            raw = obj.get_section_by_name(".text.default_vote").data()
            print("typed default_vote", units, len(raw), sha(raw))
            if units == 4:
                if not (len(raw) != len(expected)):
                    raise AssertionError()
                continue
            if not (raw == expected):
                raise AssertionError()
            check.check_object(obj, image, frames[check.START])
    print("Two five-CGU builds reproduced the entry object body and relocation roles. No new window.")


if __name__ == "__main__":
    run()
