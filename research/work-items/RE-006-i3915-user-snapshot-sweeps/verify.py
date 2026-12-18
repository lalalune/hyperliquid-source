"""Static node #115 comparison of the four reason-12 book snapshots."""
import argparse
import hashlib
import io
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

import capstone
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
sys.path.insert(0, str(ROOT / "tools"))
import fde_extents

NODE = "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
MAP = "078e5d6b1a638c2642d48f4c360d5cdb114a634bb6e99f8783a0caa649743fdf"
CASES = {
    # incoming FDE, call site, cancel, tree clone, ring clone, tree drop, ring drop, unwind drop
    0x58f9f90: (0x55c46c0,0x55c48c4,0x58f40f0,0x52230b0,0x5844a20,0x52472e0,0x585f7a0,0x5949fa0),
    0x58fa2a0: (0x54ca190,0x54ca2f4,0x58f43e0,0x522cfa0,0x58417b0,0x524c780,0x585f000,0x5949f30),
    0x58fa5b0: (0x55c49c0,0x55c4bc4,0x58f46b0,0x52230b0,0x5844a20,0x52472e0,0x585f7a0,0x5949fa0),
    0x58fa8c0: (0x54c9c70,0x54c9dd4,0x58f49a0,0x522cfa0,0x58417b0,0x524c780,0x585f000,0x5949f30),
}


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def unwind(elf, index):
    sec = elf.get_section_by_name(".eh_frame")
    rel = elf.get_section_by_name(".rela.eh_frame")
    syms = elf.get_section(rel["sh_link"])
    pc, = [r["r_offset"] for r in rel.iter_relocations() if r["r_info_type"] == 2
           and r["r_addend"] == 0 and syms.get_symbol(r["r_info_sym"])["st_shndx"] == index
           and syms.get_symbol(r["r_info_sym"])["st_value"] == 0]
    data = sec.data()
    at = pc - 8
    frame = data[at:at+84]
    size, distance, initial, length = struct.unpack_from("<IIII", frame)
    require((size, initial, length) == (80, 0, 775) and frame[82:] == bytes(2), "compiler frame")
    c = at+4-distance
    labels = {r["r_offset"]: syms.get_symbol(r["r_info_sym"]) for r in rel.iter_relocations()
              if r["r_info_type"] == 2 and r["r_addend"] == 0}
    require(labels[c+19].name == "DW.ref.rust_eh_personality", "personality")
    ls = elf.get_section(labels[pc+9]["st_shndx"])
    require(ls.name == ".gcc_except_table.sweep", "LSDA section")
    return data[c:c+32], frame, ls.data()


def build():
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        tmp = Path(tmp)
        shutil.copyfile(HERE / "sweep.rs", tmp / "sweep.rs")
        source = (ROOT/"src/node115-base/src/l1_map.rs").read_bytes()
        require(sha(source) == MAP, "map source")
        (tmp/"l1_map.rs").write_bytes(source)
        subprocess.run(["rustc", "+1.95.0", "--edition", "2024", "--test", "sweep.rs",
                        "-o", "tests"], cwd=tmp, check=True)
        tests = subprocess.check_output([str(tmp/"tests"), "--test-threads=1"], cwd=tmp, text=True)
        require("6 passed" in tests, "tests")
        print("tests", [t for t in tests.splitlines() if t.startswith("test ") and t.endswith("ok")])
        subprocess.run(["rustc", "+1.95.0", "--edition", "2024", "--crate-type", "rlib",
                        "-Ccodegen-units=256", "-Copt-level=3", "-Coverflow-checks=yes",
                        "-Crelocation-model=pie", "-Csave-temps",
                        "-Cllvm-args=-inline-threshold=190", "sweep.rs"], cwd=tmp, check=True)
        found = {}
        for p in tmp.glob("*.rcgu.o"):
            elf = ELFFile(io.BytesIO(p.read_bytes()))
            table = elf.get_section_by_name(".symtab")
            for sym in table.iter_symbols():
                index = sym["st_shndx"]
                if sym["st_info"]["type"] != "STT_FUNC" or not isinstance(index, int):
                    continue
                sec = elf.get_section(index)
                rel = elf.get_section_by_name(".rela"+sec.name)
                require(rel is None or rel["sh_info"] == index, "RELA section")
                rows = []
                for r in (rel.iter_relocations() if rel is not None else ()):
                    ref = table.get_symbol(r["r_info_sym"])
                    label = ref.name or elf.get_section(ref["st_shndx"]).name
                    rows.append((r["r_offset"], r["r_info_type"], r["r_addend"], label))
                require(sym["st_value"] == 0 and sym["st_size"] == sec.data_size, "STT_FUNC")
                found[sym.name] = found[sec.name] = (sec.data(), rows)
                if sym.name == "sweep":
                    require(sec.name == ".text.sweep", "sweep section")
                    frames = unwind(elf, index)
        raw, rows = found["sweep"]
        return raw, rows, frames, [found[r[3]] for r in rows if r[1] == 4 and r[3] != "_Unwind_Resume"]


def place(raw, rows, start, spec):
    require(len(raw) == 775 and len(rows) == len(spec), "extent")
    linked = bytearray(raw)
    for (i, kind, add, label), (off, typ, fragment, dest) in zip(rows, spec, strict=True):
        require((i, kind, add) == (off, typ, -4) and raw[i:i+4] == bytes(4), "operand")
        if typ == 2:
            require(fragment in label and raw[i-3:i] == b"\x48\x8d\x3d", "Location")
        elif typ == 9:
            require(fragment in label and raw[i-2:i] == b"\xff\x15", "GOT")
        else:
            require(typ == 4 and fragment in label and raw[i-1] == 232, "direct")
        struct.pack_into("<i", linked, i, dest+add-start-i)
    return bytes(linked)


def compare(candidate, target):
    # Compare independently decoded instructions without editing the compiled body.
    require(len(candidate) == len(target) == 775, "length")
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    diffs = []
    count = 0
    for x, y in zip(decoder.disasm(candidate, 0), decoder.disasm(target, 0), strict=True):
        count += 1
        require(x.address == y.address and x.size == y.size, "instruction boundaries")
        if x.bytes == y.bytes:
            continue
        for ins in (x, y):
            require(ins.disp_size == 1 and ins.disp_offset > 0 and
                    any(op.type == capstone.x86.X86_OP_MEM and
                        op.mem.base == capstone.x86.X86_REG_RSP and op.mem.index == 0
                        for op in ins.operands), "stack operand")
        k = x.disp_offset
        require(k == y.disp_offset and x.bytes[:k] == y.bytes[:k] and
                x.bytes[k+1:] == y.bytes[k+1:], "non-displacement change")
        if 0x6a <= x.address < 0x88:
            require(0x50 <= x.disp < 0x70, "temporary")
            expected = x.disp - 0x48
            role = "deque clone"
        elif x.disp == 8:
            expected = 0x28
            role = "capacity spill"
        else:
            require(0x10 <= x.disp < 0x30, "snapshot")
            expected = x.disp - 8
            role = "snapshot"
        require(y.disp == expected, "slot")
        diffs.append([x.address+k, role, x.bytes.hex(), y.bytes.hex()])
    require(count == 185 and x.address+x.size == 775 and len(diffs) == 28, "coverage")
    return diffs


def run():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    data = (ROOT / NODE).read_bytes()
    require(sha(data) == SHA, "digest")
    print(HERE.name, SHA, sys.version.split()[0], capstone.__version__, elftools.__version__)
    print(subprocess.check_output(["rustc", "+1.95.0", "-vV"], text=True).strip())
    obj = build()
    require(obj == build(), "two builds")
    raw, rows, (cie, frame, lsda), helpers = obj
    print("two stable builds", len(raw), sha(raw))
    elf = ELFFile(io.BytesIO(data))
    fdes = {r["start"]: r for r in fde_extents.eh_frame_records(data)[1]}
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

    def read(a, n, section=".text"):
        s = elf.get_section_by_name(section)
        i = a-s["sh_addr"]
        require(0 <= i and i+n <= s["sh_size"], "section")
        pos = s["sh_offset"]+i
        return data[pos:pos+n]

    def body(a):
        return read(a, fdes[a]["end"]-a)

    def edge(parent, site):
        instructions = {a: (n, m, arg) for a, n, m, arg in cs.disasm_lite(body(parent), parent)}
        n, m, arg = instructions[site]
        require(n == 5 and m == "call", "direct edge")
        return int(arg, 16)

    dyn = elf.get_section_by_name(".rela.dyn")
    pointers = {r["r_offset"]: r["r_addend"] for r in dyn.iter_relocations() if r["r_info_type"] == 8}
    for slot, dest in [(0x64df4a0,0x635de30), (0x64df830,0x1680c10), (0x64df4c0,0x1680cab),
                       (0x64efa28,0x5cad7b0), (0x64a3eb8,0x4449e9)]:
        require(pointers[slot] == dest, "dynamic pointer")
    location = read(0x64a3eb8, 24, ".data.rel.ro")
    require(struct.unpack_from("<QII", location, 8) == (90,306,46), "panic coordinates")
    require(read(0x4449e9, 90, ".rodata").endswith(b"/alloc/src/collections/btree/map.rs"), "path")
    plt = elf.get_section_by_name(".rela.plt")
    stub = read(0x63f0a50, 6, ".plt")
    address = 0x63f0a56+struct.unpack("<i",stub[2:])[0]
    jump, = [r for r in plt.iter_relocations() if r["r_offset"] == address]
    require(stub[:2] == bytes.fromhex("ff25") and jump["r_info_type"] == 7 and
            elf.get_section(plt["sh_link"]).get_symbol(jump["r_info_sym"]).name == "_Unwind_Resume", "PLT")
    report = dict(node115=SHA, fields=rows, cie=cie.hex(), fde=frame.hex(), lsda=lsda.hex(),
                  raw=sha(raw), cases=[])
    placed_bodies = b""
    for a, (owner, site, cancel, tc, dc, td, dd, glue) in CASES.items():
        f = fdes[a]
        target = body(a)
        require(edge(owner,site) == a and edge(a,a+0x253) == cancel, "call path")
        spec = [(0x5a,4,"BTreeMap",tc), (0x70,4,"VecDeque",dc), (0x224,4,"4next",0x5135280),
                (0x254,4,"6cancel",cancel), (0x27c,4,"BTreeMap",td), (0x288,4,"VecDeque",dd),
                (0x2a3,9,"_rjem_sdallocx",0x64df4a0), (0x2bc,2,"anon.",0x64a3eb8),
                (0x2c2,9,"unwrap_failed",0x64df830), (0x2e0,9,"_rjem_sdallocx",0x64df4a0),
                (0x2e8,4,"_Unwind_Resume",0x63f0a50), (0x2f5,4,"drop_in_place",glue),
                (0x2fd,4,"_Unwind_Resume",0x63f0a50), (0x303,9,"panic_in_cleanup",0x64df4c0)]
        result = place(raw, rows, a, spec)
        diffs = compare(result,target)
        require(sum(x!=y for x,y in zip(result,target)) == 28, "unmatched")
        direct = [dst for _,typ,_,dst in spec if typ == 4 and dst != 0x63f0a50]
        checks = []
        for dest, (b, fields) in zip(direct, helpers, strict=True):
            ref = body(dest)
            mismatch = None
            if len(b) == len(ref) and all(r[1] in (2,4,9) for r in fields):
                mismatch = sum(x!=y for i,(x,y) in enumerate(zip(b,ref))
                               if not any(o <= i < o+4 for o,*_ in fields))
            checks.append(dict(start=dest, length=len(ref), target=sha(ref), local_length=len(b),
                               local=sha(b), non_field_delta=mismatch, fields=fields))
        # Follow both normal drops and the landing pad, retaining distinct row drops.
        spot = dc == 0x5844a20
        value, guard, row, slice_drop = ((0x51c79a0,0x51be210,0x57d71e0,0x57de1e0)
                                        if spot else (0x51c7930,0x51be1b0,0x57d7130,0x57de170))
        resume, panic, free = 0x63f0a50, 0x64df4c0, 0x64df4a0
        destinations = [
            (0x51e27a0,value,0x51e27a0,guard,resume,panic),
            (row,row,row,panic,row,slice_drop,resume,panic,panic),
            (td,dd,free,free,resume),
        ]
        for entry,(b,rels),dests in zip(checks[-3:], helpers[-3:], destinations, strict=True):
            start = entry["start"]
            placed = bytearray(b)
            require(entry["non_field_delta"] == 0, "drop extent/content")
            for (i,kind,add,name),dest in zip(rels,dests,strict=True):
                require(add == -4 and b[i:i+4] == bytes(4), "drop relocation")
                if kind == 4:
                    require(b[i-1] in (0xe8,0xe9) and (dest in fdes or dest == resume), "drop edge")
                else:
                    require(kind == 9 and b[i-2:i] in (bytes.fromhex("ff15"), bytes.fromhex("ff25"))
                            and dest in (panic,free), "drop GOT")
                struct.pack_into("<i",placed,i,dest+add-start-i)
            require(placed == body(start), "placed drop")
            entry["destinations"] = dests
            entry["placed"] = sha(placed)
        require(helpers[-1][1][0][3] == rows[4][3] and helpers[-1][1][1][3] == rows[5][3],
                "normal and exceptional helper identities")
        linked = bytearray(frame)
        struct.pack_into("<Ii",linked,4,f["fde"]+4-f["cie"],a-f["fde"]-8)
        struct.pack_into("<i",linked,17,f["lsda"]-f["fde"]-17)
        placed_cie = bytearray(cie)
        struct.pack_into("<i",placed_cie,19,0x64efa28-f["cie"]-19)
        require(placed_cie == read(f["cie"],32,".eh_frame") and
                linked == read(f["fde"],84,".eh_frame") and
                lsda == read(f["lsda"],52,".gcc_except_table"), "unwind")
        for i in range(775):
            bad = bytearray(target)
            bad[i] ^= 1
            try:
                compare(result,bytes(bad))
            except ValueError:
                continue
            raise ValueError(f"accepted corruption at {i}")
        for i, (off, kind, name, dest) in enumerate(spec):
            wrong = spec.copy()
            wrong[i] = (off,kind,name,dest+8)
            try:
                compare(place(raw,rows,a,wrong),target)
            except ValueError:
                continue
            raise ValueError("accepted wrong destination")
        for b,r in [(raw[:-1],rows),(raw,rows[:-1]),(raw,[(0x5a,9,-4,rows[0][3]),*rows[1:]]),
                    (raw,[(0x5a,4,0,rows[0][3]),*rows[1:]])]:
            try:
                place(b,r,a,spec)
            except ValueError:
                continue
            raise ValueError("accepted malformed comparison")
        delta = [[i,x,y] for i,(x,y) in enumerate(zip(raw,target)) if x!=y]
        print(hex(a),hex(f["end"]),"raw",775-len(delta),"placed",747,
              "stack differences",len(diffs),"controls 793",sha(target))
        print("helpers (target,local,delta)",[(r["length"],r["local_length"],r["non_field_delta"]) for r in checks])
        report["cases"].append(dict(fde=f,caller=[owner,site,read(site-6,24).hex()],
            placements=spec,target=sha(target),raw_differences=delta,placed=sha(result),
            remaining=diffs,helpers=checks))
        placed_bodies += result
    for name, contents in [("raw.bin",raw),("placed.bin",placed_bodies),
                           ("comparison.json",(json.dumps(report,indent=2)+chr(10)).encode())]:
        if args.write:
            (HERE/name).write_bytes(contents)
        require((HERE/name).read_bytes() == contents, name)


if __name__ == "__main__":
    run()
