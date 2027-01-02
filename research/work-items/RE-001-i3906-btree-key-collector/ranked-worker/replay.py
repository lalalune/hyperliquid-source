# SPDX-License-Identifier: MIT
"""RE-001 #3906. Follow the ranked producer to Rayon worker dispatch."""
import json
from pathlib import Path
import runpy
import struct
import subprocess as sp
import sys
import tempfile

here = Path(__file__).resolve().parent
base = runpy.run_path(str(here.parent / "ranked-bridge/replay.py"))
m = base["m"]
read, sha = m["read"], m["sha"]
code = base["source"].replace("let hit = lookup(context, *key)?;",
    "let copied = *key;\n            let hit = lookup(context, copied)?;")
code = code.replace("&'a u8,", "&'a bool,").replace("flag: u8", "flag: bool")
code = code.replace("(15, 1, 2, 3, 4)", "(15, true, 2, 3, 4)").replace("&15, &1,", "&15, &true,")
code += '\nfn main() { std::hint::black_box(project as *const ()); }\n'
profile = (base["here"] / "profile.toml").read_text().replace('[lib]\ncrate-type=["cdylib"]','[[bin]]\nname="row"')
command = base["command"] + " -Clink-arg=-Wl,--unresolved-symbols=ignore-all"
test_command = "cargo +1.95.0 test --offline --locked --bin row"


def build(test):
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        root = Path(tmp)/"run"
        root.mkdir()
        (root/"Cargo.toml").write_text(profile)
        (root/"Cargo.lock").write_bytes((base["here"]/"deps.lock").read_bytes())
        (root/"row.rs").write_text(code)
        sp.run(command.split(), cwd=root, check=True)
        out = {}
        for obj in sorted((root/"target/release/deps").glob("row-*.row.*.o")):
            out.update(m["extract"](obj, "."))
        if test:
            log = sp.check_output(test_command.split(), cwd=root, text=True)
            if not ("2 passed" in log):
                raise AssertionError()
        return out


def select(s):
    bridge, = [k for k in s if "24bridge_producer_consumer6helper17" in k]
    if not (s[bridge][0].hex() == (base["here"]/"bridge.hex").read_text().strip()):
        raise AssertionError()
    def edge(name, off):
        x, = [x for x in s[name][1] if x["offset"] == off]
        return x["symbol"]
    worker = edge(bridge, 341)
    cross = edge(worker, 183)
    cold = edge(worker, 173)
    join = edge(worker, 80)
    if not (edge(join, 421) == bridge):
        raise AssertionError()
    if not (edge(cold, 142) == edge(cross, 161)):
        raise AssertionError()
    names = [bridge, worker, cross, cold, join, edge(cross, 150), edge(cross, 500)]
    return [(k, *s[k]) for k in names]


def measure(folder, specs, slots, locations, built):
    frames = sp.check_output(["readelf", "-wf", m["node"]], text=True).splitlines()
    dyn = sp.check_output(["readelf", "-rW", m["node"]], text=True).splitlines()
    bindings, data, records, windows, files = [], [], [], [], {}
    for addr, (dest, suffix, line, col) in locations.items():
        slots[addr] = dest
        raw = read(addr, 24, ".data.rel.ro")
        zero, size, l, c = struct.unpack("<QQII", raw)
        if not ((zero, l, c) == (0, line, col)):
            raise AssertionError()
        path = read(dest, size, ".rodata")
        if not (path.endswith(suffix.encode())):
            raise AssertionError()
        data.append([hex(addr), raw.hex(), sha(path), suffix])
    for addr, value in slots.items():
        row, = [s for s in dyn if s.startswith(f"{addr:016x} ")]
        if not ("RELATIVE" in row and row.endswith(f" {value:x}")):
            raise AssertionError()
        bindings.append(row)
    if not (read(0x79c43f, 40, ".rodata") == b"internal error: entered unreachable code"):
        raise AssertionError()
    if not (read(0x63f0a50, 6, ".plt").hex() == "ff2522d70f00"):
        raise AssertionError()
    if not (any(s.startswith("00000000064ee178 ") and "_Unwind_Resume@" in s for s in dyn)):
        raise AssertionError()
    accessor = read(0x5bbd780, 17)
    if not (accessor.hex() == "64488b042500000000488d8078fbffffc3"):
        raise AssertionError()
    tls = struct.unpack_from("<i", accessor, 12)[0]
    if not (tls == -0x488):
        raise AssertionError()
    for idx, label, a, n, edges in specs:
        name, b, r = built[idx]
        t = read(a, n)
        frame, = [s for s in frames if " FDE " in s and f"pc={a:016x}..{a+n:016x}" in s]
        if not (len(b) == n == sum(i.size for i in m["decoder"].disasm(t, a))):
            raise AssertionError()
        placed = bytearray(b)
        for x, dest in zip(r, edges, strict=True):
            j, kind = x["offset"], x["kind"]
            if not (x["width"] == 4 and b[j:j+4] == bytes(4)):
                raise AssertionError()
            if kind == 22:
                if not ("WORKER_THREAD_STATE" in x["symbol"] and dest == tls and x["addend"] == -4):
                    raise AssertionError()
                x["relaxation"] = "gottpoff-ie-le"
                # IE mov through RIP to LE immediate, preserving the destination register.
                rex, opcode, modrm = b[j-3:j]
                if not (rex in (0x48, 0x4c) and opcode == 0x8b and modrm & 0xc7 == 5):
                    raise AssertionError()
                placed[j-3:j] = bytes([0x48 | ((rex >> 2) & 1), 0xc7, 0xc0 | (modrm >> 3 & 7)])
                val = tls
            elif kind == 23:
                if not ("PANIC_COUNT" in x["symbol"] and x["addend"] in (0, 8)):
                    raise AssertionError()
                x["tls_offset"] = dest
                val = dest + x["addend"]
            else:
                if not (kind in (2, 4, 9) and x["addend"] == -4):
                    raise AssertionError()
                if kind == 9:
                    if not (dest in slots):
                        raise AssertionError()
                val = dest - a - j - 4
            struct.pack_into("<i", placed, j, val)
        stats = m["compare"](b, t, r)
        if not (stats["relocation_qualified"] and placed == t and b != t):
            raise AssertionError()
        if not (not m["compare"](b, read(a+1, n), [])["relocation_qualified"]):
            raise AssertionError()
        for j in range(n):
            bad = bytearray(t)
            bad[j] ^= 1
            if not (placed != bad):
                raise AssertionError()
        print(hex(a), label, stats["raw_equal_bytes"], "raw", len(r), "fields", n, "placed, shifted and bit flips rejected")
        path = str(folder.relative_to(Path.cwd()))
        evidence = path + "/records.json"
        files[f"{a:x}.hex"] = b.hex() + "\n"
        windows.append(dict(id=f"node115-foundation-ranked-{a:x}", component="foundation",
            dependency="vendored-crates", target="node115", label=f"Ranked Rayon {label} ({a:#x})",
            start=a, end=a+n, target_body_sha256=sha(t), source_kind="Rust 1.95.0 ThinLTO rayon-core 1.12.1",
            boundary_basis="Complete readelf FDE and rustc ELF STT_FUNC", evidence=evidence,
            source=dict(path=f"{path}/{a:x}.hex", encoding="hex", offset=0, length=n, body_sha256=sha(b)),
            relocations=dict(path=evidence, pointer=["records", len(records), "relocations"])))
        records.append(dict(symbol=name, frame=frame, source=b.hex(), target=t.hex(), relocations=r,
                            destinations=list(map(hex, edges)), stats=stats))
    result = dict(target_sha256=m["digest"], command=command, tests=test_command,
                  code_sha256=sha(code.encode()), profile_sha256=sha(profile.encode()),
                  bindings=bindings, locations=data, accessor=accessor.hex(), records=records)
    for key, obj in [("records", result), ("proposal", dict(schema_version=1, windows=windows))]:
        files[key+".json"] = json.dumps(obj, indent=2) + "\n"
    for filename, contents in files.items():
        if sys.argv[1:] == ["--emit"]:
            (folder/filename).write_text(contents)
        else:
            if not ((folder/filename).read_text() == contents):
                raise AssertionError()


def repeat():
    built = select(build(True))
    if not (built == select(build(False))):
        raise AssertionError()
    print("RE-001 #3906 node #115", m["digest"], "two builds agree, two Rust tests passed")
    if not (read(0x3ebd964, 5) == b"\xe8" + struct.pack("<i", 0x3b92090-0x3ebd969)):
        raise AssertionError()
    return built


if __name__ == "__main__":
    built = repeat()
    if not ("9in_worker17" in built[1][0] and "in_worker_cross" in built[2][0]):
        raise AssertionError()
    if not ("LocalKey" in built[3][0]):
        raise AssertionError()
    if not (read(0x6474550, 8, ".data.rel.ro") == bytes(8)):
        raise AssertionError()
    specs = [
        (1, "in_worker", 0x3b92090, 189, [-0x488,0x64e4e70,0x3b88f90,0x6474550,0x3f13fd0,0x3b90b30]),
        (2, "in_worker_cross", 0x3b90b30, 518, [0x3719c50,0x5bbfe20,0x64e6ca0,0x64e6cb0,0x64e6ca8,
         0x79c43f,0x6465548,0x64df730,0x64bd860,0x64df848,0x3d08c30,0x63f0a50,0x64df4c0]),
        (3, "cold LocalKey::with", 0x3f13fd0, 486, [0x371e650,0x5bbfe20,0x64e6cc0,0x64e6ca0,
         0x64e6ca8,0x79c43f,0x6465548,0x64df730,0x647dc58,0x64e09a8,0x64bd860,0x64df848,
         0x3f37cf0,0x63f0a50,0x64df4c0])]
    slots = {0x64e4e70:0x5bbc210,0x6474550:0x3ced370,0x64e6ca0:0x5bbebc0,0x64e6cb0:0x5bbbb60,
             0x64e6ca8:0x5bc0d90,0x64df730:0x1680e60,0x64df848:0x1681e40,0x64df4c0:0x1680cab,
             0x64e6cc0:0x5bc0b40,0x64e09a8:0x5c9d1c0}
    locations = {0x6465548:(0x43bbaf,"rayon-core/src/job.rs",230,32),
                 0x64bd860:(0x430907,"rayon-core/src/sleep/counters.rs",258,9),
                 0x647dc58:(0x438966,"std/src/thread/local.rs",479,25)}
    measure(here, specs, slots, locations, built)
