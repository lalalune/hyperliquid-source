"""RE-006 #3911. Three metered unbounded sends (0x2ceda40, 0x2cedc50, 0x2cedf60) as whole #115 FDEs.

No arguments: recheck the stored bodies against #115. --self-test adds the
corruption controls. --rebuild compiles source/ twice with an empty CARGO_HOME
and requires the stored bodies, relocations and unwind records. --write (with
--rebuild) refreshes records.json and rebuilt.hex. Nothing captured or built runs.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import io
import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.parent / "RE-012-node115-pool-constructor"))
from proof import Object, SHA256, compare, displacement, eh_frame_records, image, require, sections, sha, stable

unwind = runpy.run_path(str(HERE.parent / "RE-001-node115-residual-collection-drops/check.py"))
PLT32, GOTPCREL = 4, 9
COPY = ("memcpy", GOTPCREL, 0x64df508)
ABORT = ("process5abort", GOTPCREL, 0x64e02e8)
RESUME = ("_Unwind_Resume", PLT32, 0x63f0a50)
PANIC = ("panic_in_cleanup", GOTPCREL, 0x64df4c0)
RELATIVE = {0x64e02e8: 0x5c9b050, 0x64df4c0: 0x1680cab}


def _strict_object_pairs_212_2034(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def edges(find, drop, name, wide=False):
    find, drop = ("10find_block", PLT32, find), (name, PLT32, drop)
    head = [COPY, COPY, find, COPY, COPY, COPY] if wide else [find]
    return head + [drop, ABORT, drop, RESUME, PANIC]


CASES = [
    ("listener task, 64-byte item", 0x2ceda40, 525, edges(0x2cd0010, 0x2c995f0, "messages..Task$GT$")),
    ("execution state view, 176-byte item", 0x2cedc50, 424, edges(0x2cd0390, 0x2ca03a0, "messages..PeerView$GT$", True)),
    ("mempool item, 48 bytes", 0x2cedf60, 422, edges(0x2ccfc90, 0x2c9b1b0, "Stored")),
]
# Direct call sites of each send, from the RE-012-i3911-metered-send records.
CALLERS = {0x2af93b6: 0x2ceda40, 0x2af76e6: 0x2cedc50, 0x2e0dbfa: 0x2cedf60, 0x2e1b3dd: 0x2cedf60, 0x2e1e913: 0x2cedf60}
CARGO = ["cargo", "+1.95.0", "rustc", "--offline", "--locked", "--release", "--bin", "probe"]
RUSTC = ["-Csave-temps", "-Cllvm-args=-inline-threshold=275"]


def build(edit=None):
    """One clean build of a source copy; returns the probe crate's objects."""
    (ROOT / "work").mkdir(exist_ok=True)
    # The copy sits as deep as source/ so the relative vendor paths resolve.
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        src = Path(tmp) / "p" / "source"
        shutil.copytree(HERE / "source", src)
        if edit:
            path = src / edit[0]
            text = path.read_text()
            require(text.count(edit[1]) == 1, "control edit")
            path.write_text(text.replace(edit[1], edit[2]))
        home = Path(tmp) / "cargo-home"
        home.mkdir()
        env = {k: v for k, v in os.environ.items() if not k.startswith("CARGO") and k not in ("RUSTFLAGS", "RUSTC_WRAPPER")}
        env |= {"CARGO_HOME": str(home), "CARGO_BUILD_JOBS": "4", "CARGO_INCREMENTAL": "0"}
        subprocess.run(CARGO + ["--target-dir", str(Path(tmp) / "t"), "--"] + RUSTC, cwd=src, env=env, check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return [p.read_bytes() for p in sorted((Path(tmp) / "t/release/deps").glob("probe*.rcgu.o"))
                if ".probe." in p.name]


def senders(blobs):
    """Every compiled send_status body with its relocations and unwind record."""
    found = []
    for blob in blobs:
        with tempfile.NamedTemporaryFile(suffix=".o") as f:
            f.write(blob)
            f.flush()
            obj = Object(Path(f.name))
        elf = ELFFile(io.BytesIO(blob))
        syms = elf.get_section_by_name(".symtab")
        for name, sec, pos, size, kind in obj.symbols:
            if kind != 2 or not sec or "11send_status17h" not in name:
                continue
            body = obj.data[sec]
            require(not pos and size == len(body), "whole function section")
            refs = [dict(offset=o, kind=k, addend=a, symbol=stable(s[0])) for o, k, a, s in obj.rela(sec)]
            sym, = syms.get_symbol_by_name(name)
            found.append((body, refs, unwind["object_unwind"](elf, sym)))
    return found


def pick(found, name):
    hit = [u for u in found if any(name in r["symbol"] for r in u[1])]
    require(len(hit) == 1, f"one sender for {name}")
    return hit[0]


class Native:
    def __init__(self):
        self.im = image()
        self.elf = ELFFile(io.BytesIO(self.im.blob))
        self.frames = {r["start"]: r for r in eh_frame_records(self.im.blob, sections(self.im.blob))[1]}
        self.relative = self.im.relative()

    def facts(self):
        """Edge destinations are real: FDE starts, imports and RELATIVE slots."""
        im = self.im
        require(im.imports[COPY[2]] == "memcpy", "memcpy slot")
        for slot, dest in RELATIVE.items():
            require(self.relative[slot] == dest and dest in self.frames, f"slot {slot:#x}")
        for _, start, size, rows in CASES:
            require(im.exact_fde(start) == (start, start + size), f"FDE {start:#x}")
            for _, kind, dest in rows:
                require(kind == GOTPCREL or dest == RESUME[2] or dest in self.frames, f"callee {dest:#x} is no FDE start")
        stub = im.read(RESUME[2], 16)
        at = stub.index(b"\xff\x25")
        slot = displacement(RESUME[2], stub, at + 2)
        require(im.imports.get(slot) == "_Unwind_Resume", "resume stub")
        for site, dest in CALLERS.items():
            call = im.read(site, 5)
            require(call[0] == 0xE8 and displacement(site, call, 1) == dest, f"caller {site:#x}")


def verify_body(native, start, size, rows, body, refs):
    """Raises unless body equals the native FDE with every operand bound."""
    require(len(body) == len(native) == size, "extent")
    linked = bytearray(body)
    for (want, kind, dest), r in zip(rows, refs, strict=True):
        off = r["offset"]
        require(want in r["symbol"] and r["kind"] == kind and r["addend"] == -4, "relocation record")
        require(body[off:off + 4] == bytes(4), "unlinked field")
        linked[off:off + 4] = (dest - 4 - start - off).to_bytes(4, "little", signed=True)
        opcode = body[off - 2:off] == b"\xff\x15" if kind == GOTPCREL else body[off - 1] == 0xE8
        require(opcode, "call opcode")
    result = compare(body, native, refs)
    require(result["relocation_qualified"], "bytes outside relocations")
    require(bytes(linked) == native, "linked prediction")
    return result


def rejected(call, *args):
    try:
        call(*args)
    except (ValueError, AssertionError):
        return True
    return False


def self_test(nat, stored):
    """Every one-bit change of the target is rejected, relocation fields included."""
    count = 0
    for (_, start, size, rows), (body, refs) in zip(CASES, stored, strict=True):
        native = nat.im.read(start, size)
        for pos in range(size):
            bad = bytearray(native)
            bad[pos] ^= 1 << (pos % 8)
            require(rejected(verify_body, bytes(bad), start, size, rows, body, refs), "accepted target change")
            count += 1
        for pos in (0, size // 2, size - 7):
            bad = bytearray(body)
            bad[pos] ^= 1
            require(rejected(verify_body, native, start, size, rows, bytes(bad), refs), "accepted source change")
            count += 1
        require(rejected(verify_body, native[:-1], start, size, rows, body, refs), "accepted truncation")
        require(rejected(verify_body, native, start, size, rows[1:], body, refs), "accepted missing edge")
        moved = [refs[0] | {"offset": refs[0]["offset"] + 1}] + refs[1:]
        require(rejected(verify_body, native, start, size, rows, body, moved), "accepted moved field")
        count += 3
    return count


def load():
    data = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_212_2034)
    code = bytes.fromhex((HERE / "rebuilt.hex").read_text())
    out = []
    for r in data["records"]:
        body = code[r["source_offset"]:r["source_offset"] + r["source_size"]]
        require(sha(body) == r["source_body_sha256"], "stored body")
        out.append((body, r["relocations"]))
    require(sum(len(b) for b, _ in out) == len(code) and data["target_sha256"] == SHA256, "stored records")
    return data, out


def unwind_record(*args):
    """Checked unwind data. The offset to the shared CIE depends on function order in the object, so it is blanked."""
    row = unwind["check_unwind"](*args)
    return row | {"fde_hex": row["fde_hex"][:8] + "0" * 8 + row["fde_hex"][16:]}


def report(nat, found, control):
    records, code = [], b""
    for role, start, size, rows in CASES:
        body, refs, uw = pick(found, rows[-3][0])
        native = nat.im.read(start, size)
        result = verify_body(native, start, size, rows, body, refs)
        for r, (_, _, dest) in zip(refs, rows):
            r["width"], r["destination"] = 4, dest
        records.append(dict(
            role=role, start=start, end=start + size, source_offset=len(code), source_size=size,
            source_body_sha256=sha(body), target_body_sha256=sha(native), relocations=refs, comparison=result,
            unwind=unwind_record(nat.im.blob, nat.elf, nat.frames[start], uw)))
        code += body
    source = {str(p.relative_to(HERE / "source")): sha(p.read_bytes())
              for p in sorted((HERE / "source").rglob("*")) if p.is_file()}
    return dict(target_sha256=SHA256, build=CARGO + ["--"] + RUSTC, source_sha256=source,
                source_control=control, records=records), code


CONTROL = ("channel.rs", ".map_err(|error::SendError(item)| item);", ";")


def rebuild(nat, write):
    require("registry+" not in (HERE / "source/Cargo.lock").read_text(), "registry dependency")
    # Independent builds: two identical, one with tokio's error left wrapped.
    with ThreadPoolExecutor(3) as pool:
        first, second, control = pool.map(build, (None, None, CONTROL))
    a, b = senders(first), senders(second)
    key = lambda u: u[0]
    require(sorted(a, key=key) == sorted(b, key=key), "two builds differ")
    sizes = {}
    for role, start, size, rows in CASES:
        body, refs, _ = pick(senders(control), rows[-3][0])
        native = nat.im.read(start, size)
        require(rejected(verify_body, native, start, size, rows, body, refs), "source control matched")
        sizes[hex(start)] = len(body)
    result, code = report(nat, a, dict(edit=list(CONTROL), sizes=sizes))
    for name, text in (("records.json", json.dumps(result, indent=1) + "\n"), ("rebuilt.hex", code.hex() + "\n")):
        if write:
            (HERE / name).write_text(text)
        require((HERE / name).read_text() == text, f"{name} not reproduced")


def main():
    ap = argparse.ArgumentParser()
    for flag in ("--self-test", "--rebuild", "--write"):
        ap.add_argument(flag, action="store_true")
    args = ap.parse_args()
    nat = Native()
    nat.facts()
    if args.rebuild:
        rebuild(nat, args.write)
        print("rebuild: two clean builds with empty CARGO_HOME are identical, source control rejected")
    _, stored = load()
    for (role, start, size, rows), (body, refs) in zip(CASES, stored, strict=True):
        c = verify_body(nat.im.read(start, size), start, size, rows, body, refs)
        print(f"{start:#x} {role}: {size}/{size} bytes, raw equal {c['raw_equal_bytes']}, "
              f"{len(refs)} bound relocations, 0 other differences")
    if args.self_test:
        print(f"self-test: {self_test(nat, stored)} corruption controls rejected")
    print("PASS", sum(size for _, _, size, _ in CASES), "bytes, node #115", SHA256)


if __name__ == "__main__":
    main()
