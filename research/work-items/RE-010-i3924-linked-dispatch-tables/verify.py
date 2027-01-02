"""RE-010 #3924. Link paired selector and venue sections and check their dispatch data."""
import csv
from hashlib import sha256
import importlib.util
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PACKETS = ROOT / "research/work-items"
KEY = PACKETS / "RE-010-node115-recording-key-pair"
VENUE = PACKETS / "RE-010-node115-venue-name-handlers"
sys.path.insert(0, str(KEY))
import routers
from routers import check, unwind

spec = importlib.util.spec_from_file_location("venue", VENUE / "verify.py")
vn = importlib.util.module_from_spec(spec)
spec.loader.exec_module(vn)
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
RUST = ["rustc", "+1.95.0"]
SYSROOT = Path(subprocess.check_output(RUST + ["--print", "sysroot"], text=True).strip())
LLD = [SYSROOT / "lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld", "-flavor", "gnu"]
OPTIONS = ["-e", "0", "--gc-sections", "--emit-relocs", "--no-relax", "--unresolved-symbols=ignore-all"]
# Layout inputs are in the two scripts. Additional expected addresses are checked after linking.
GROUPS = {
    "central": [(".handlers", ".names", [0x2668210])],
    "upper": [(".selectors", ".keys", [0x4e0fd10, 0x4e10080]),
              (".handlers", ".names", [0x59f6fa0, 0x59f7180])],
}


def build(folder):
    # Apply the recording-key-pair packet's receiver change to the MIT selector.
    files = routers.k.key.inputs()
    files["key_selector.rs"] = (files["key_selector.rs"]
        .replace("impl<V> Action<", "impl<V> crate::dispatch::Nested<")
        .replace("match self {", "match &*self.inner {")
        .replace("nested.inner.select_keys", "nested.select_keys"))
    files["kroot.rs"] = files["kroot.rs"].replace("Action::<Payload, V>::select_keys",
                                                  "Nested::<Payload, V>::select_keys")
    check({k: sha256(v.encode()).hexdigest() for k, v in files.items()} ==
          json.loads((KEY / "census.json").read_bytes())["router_inputs"], "selector inputs")
    for name, src in files.items():
        (folder / name).write_text(src, encoding="utf-8")
    subprocess.run(RUST + routers.k.FLAGS + ["kroot.rs"], cwd=folder, check=True)
    for prefix in ("rec", "timed"):
        subprocess.run(["objcopy", "--prefix-symbols=" + prefix + "_", "kroot.o", prefix + ".o"],
                       cwd=folder, check=True)
    subprocess.run(RUST + vn.FLAGS + ["--crate-type=bin", "--crate-name=vn", "--emit=obj",
                   "--out-dir", folder, "-Csave-temps", "-Awarnings", VENUE / "main.rs"], cwd=ROOT, check=True)
    obj, = [p for p in folder.glob("vn.vn.*.rcgu.o") if b"venue_name_handler_a17" in p.read_bytes()
            and any(vn.SYMBOL.fullmatch(names[0]) for names, *_ in unwind.Object(p.read_bytes()).functions())]
    obj.rename(folder / "venue.o")


def link(folder, group, linker, shift=False):
    inputs = ["rec.o", "timed.o"] if group == "upper" else []
    script = HERE / (group + ".ld")
    if shift:
        lines = script.read_text(encoding="utf-8").splitlines()
        for i, line in enumerate(lines):
            if line.strip().startswith((".names ", ".keys ")):
                va = line.split()[1]
                lines[i] = line.replace(va, hex(int(va, 16) + 4))
        script = folder / "shifted.ld"
        script.write_text("\n".join(lines) + "\n", encoding="utf-8")
    subprocess.run(linker + OPTIONS + ["-T", script, *inputs, "venue.o", "-o", "layout"],
                   cwd=folder, check=True)
    return ELFFile(io.BytesIO((folder / "layout").read_bytes()))


def relocations(elf, name):
    rela = elf.get_section_by_name(".rela" + name)
    symbols = elf.get_section(rela["sh_link"])
    for r in rela.iter_relocations():
        s = symbols.get_symbol(r["r_info_sym"])
        yield r["r_offset"], r["r_info_type"], s["st_value"], r["r_addend"]


def read(node, section, va, size):
    pos = node._offset(section, va)
    check(node._offset(section, va + size - 1) == pos + size - 1, "section extent")
    return node.data[pos:pos+size]


def check_reader(start, linked, native, calls, row):
    # Do not let the normalizations admit an arbitrary call displacement.
    bindings = {r["offset"]: r.get("target_va") or int(r["destination"], 16)
                for r in row["relocations"] if r["kind"] != 2}
    check(sorted(calls) == [(off, 4) for off in sorted(bindings)], "call relocation coverage")

    def matches(data):
        return unwind.same_code(linked, calls, data) and all(
            start+off+4+struct.unpack_from("<i", data, off)[0] == dest
            for off, dest in bindings.items())

    check(matches(native), "reader or call changed")
    for i in range(len(native)):
        damaged = bytearray(native)
        damaged[i] ^= 1
        check(not matches(damaged), "reader mutation")
    return bindings


def equal(a, b):
    check(a == b, "raw mismatch")
    count = 0
    for i in range(len(a)):
        bad = bytearray(a)
        bad[i] ^= 1
        check(bad != b, "corruption not detected")
        count += 1
    return count


def compare(folder, node, missing):
    build(folder)
    observations = (json.loads((KEY / "census.json").read_bytes())["records"] +
                    json.loads((VENUE / "records.json").read_bytes())["copies"])
    result = {"target_sha256": SHA, "readers": [], "data": [], "padding": []}
    for group, groups in GROUPS.items():
        elf = link(folder, group, LLD)
        shifted = link(folder, group, LLD, shift=True)
        gnu = link(folder, group, ["ld", "--no-warn-rwx-segments"])
        for name in [".messages", ".exceptions"] + [g[1] for g in groups]:
            section = elf.get_section_by_name(name)
            addr, data = section["sh_addr"], section.data()
            kind = ".gcc_except_table" if name == ".exceptions" else ".rodata"
            target = read(node, kind, addr, len(data))
            check(gnu.get_section_by_name(name).data() == data, "linker disagreement")
            count = equal(data, target)
            result["data"].append(dict(group=group, section=name, va=hex(addr), size=count,
                                       linked=data.hex(), native=target.hex()))
        for text, table, readers in groups:
            keys = table == ".keys"
            n, size = (92, 873) if keys else (4, 466)
            code, words = [elf.get_section_by_name(x) for x in (text, table)]
            base, addr = code["sh_addr"], words["sh_addr"]
            check(len(words.data()) == n*4*len(readers), "table extent")
            check(base == readers[0] and base+code["sh_size"] == readers[-1]+size, "text extent")
            moved = shifted.get_section_by_name(table)
            check(moved["sh_addr"] == addr+4, "control did not shift table")
            moved_text = shifted.get_section_by_name(text).data()
            rels = list(relocations(elf, table))
            check(len(rels) == n*len(readers), "cell count")
            obj = unwind.Object((folder / ("kroot.o" if keys else "venue.o")).read_bytes())
            if len(readers) == 2:
                gap = code.data()[size:readers[1]-base]
                other = gnu.get_section_by_name(text).data()[size:readers[1]-base]
                check(other != gap and len(other) == len(gap), "GNU alignment control")
                equal(gap, node.body(base+size, len(gap)))
                result["padding"].append(dict(va=hex(base+size), lld=gap.hex(), gnu=other.hex()))
            for i, start in enumerate(readers):
                at = addr + i*n*4
                check(missing.pop(start) == (at, n), "prior table identity")
                label = next((row[3] for row in vn.COPIES if row[0] == start), None)
                symbol = "11select_keys17" if keys else "20venue_name_handler_" + label + "17"
                (_, index, off, extent), = [f for f in obj.functions() if symbol in f[0][0]]
                frame = node.frame(start)
                check(size == extent == frame["range"] and unwind.cause(obj.frame(index, off), frame) == "equal",
                      "function or frame mismatch")
                if not keys:
                    check(frame["lsda_va"] == elf.get_section_by_name(".exceptions")["sh_addr"] + 24*i,
                          "exception table owner")
                raw = obj.body(index, off, size)[0]
                prior = (KEY / "bodies.bin").read_bytes() if keys else bytes.fromhex(
                    (VENUE / f"rebuilt-{label}.hex").read_text(encoding="utf-8"))
                check(raw == prior, "prior reader source")
                linked = code.data()[start-base:start-base+size]
                native = node.body(start, size)
                calls, refs = [], {}
                for p, kind, s, add in relocations(elf, text):
                    if not start <= p < start+size:
                        continue
                    if kind == 2:
                        disp, = struct.unpack_from("<i", linked, p-start)
                        check(disp == s+add-p, "PC32 reference")
                        refs[p-start] = p+disp+4
                    else:
                        check(kind in (4, 9) and p+4 <= start+size, "unexpected code relocation")
                        calls.append((p-start, 4))
                ref = 31 if keys else 186
                changed, = struct.unpack_from("<i", moved_text, start-base+ref)
                check(start+ref+4+changed == at+4, "shifted LEA")
                expected = {31: at}
                if not keys:
                    msg = elf.get_section_by_name(".messages")["sh_addr"]
                    expected = {186: at, 207: msg, 224: msg+86, 361: msg+50}
                check(refs == expected and len(calls) == (29 if keys else 10), "reference set")
                row, = [r for r in observations if r["start"] == start]
                bindings = check_reader(start, linked, native, calls, row)
                site = row["caller"] if keys else int(row["router_call"], 16)
                call = node.body(site, 5)
                check(call[0] == 0xe8 and site+5+struct.unpack_from("<i", call, 1)[0] == start,
                      "caller edge")
                insns = list(capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64).disasm(native, start))
                check(sum(x.size for x in insns) == size, "incomplete decode")
                boundaries = {x.address for x in insns}
                offsets = []
                for j in range(n):
                    p, kind, s, add = rels[i*n+j]
                    disp, = struct.unpack_from("<i", words.data(), p-addr)
                    negative, = struct.unpack_from("<i", moved.data(), p-addr)
                    check(negative == disp-4, "shifted table control")
                    check((p, kind, s) == (at+4*j, 2, base) and disp == s+add-p, "cell relocation")
                    check(at+disp in boundaries, "arm outside reader or inside instruction")
                    offsets.append(at+disp-start)
                result["readers"].append(dict(start=hex(start), size=size, fde=hex(frame["fde"]),
                    lsda=frame["lsda_va"], frame="equal", source_sha256=sha256(raw).hexdigest(),
                    caller=hex(site), table=hex(at), compiled_offsets=offsets, references=refs,
                    call_targets=bindings,
                    linked=linked.hex(), native=native.hex(),
                    raw_equal=sum(x == y for x,y in zip(linked,native))))
    check(not missing, "incomplete prior set")
    return json.dumps(result, indent=2, sort_keys=True) + "\n"


def main():
    node = unwind.load_target()
    check(sha256(node.data).hexdigest() == SHA, "wrong target")
    with (PACKETS / "RE-002-node115-action-dispatch-data-closure/jump-tables.tsv").open() as f:
        rows = list(csv.DictReader(f, delimiter="\t"))
    missing = {int(r["reader"], 16): (int(r["table"], 16), int(r["cells"]))
               for r in rows if r["all_cells_equal"] == "0"}
    check(len(rows) == 27 and len(missing) == 5, "prior snapshot")
    with TemporaryDirectory(dir=ROOT / "work") as a, TemporaryDirectory(dir=ROOT / "work") as b:
        output = compare(Path(a), node, missing.copy())
        check(output == compare(Path(b), node, missing.copy()), "build drift")
    path = HERE / "records.json"
    if sys.argv[1:] == ["--write"]:
        path.write_text(output, encoding="utf-8")
    check(path.read_text(encoding="utf-8") == output, "packet drift")
    print("RE-010 #3924 Linux x86-64 node #115", SHA)
    for r in json.loads(output)["readers"]:
        print(r["start"], r["size"], "bytes,", r["raw_equal"], "raw equal, frame equal, table", r["table"])
    print("Shift +4 changes 196 signed cells by -4 and five reader LEAs by +4")
    print("3,144 reader and 1,139 data/padding byte mutations rejected per build")
    print("Two builds, 196 PC32 cells, 14 data references, 1046 data bytes, 72 exception bytes, 21 padding bytes")


if __name__ == "__main__":
    main()
