"""RE-002 #3929. Predict timer poll locations from signed switch tables."""
import argparse
from array import array
from bisect import bisect_right
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from fde_extents import eh_frame_records

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SOURCE = HERE.parent / "RE-002-node115-elf-timer-polls"
# Independently registered callees. Arc monomorph hashes differ between builds.
CALLEES = {
    "sleep5sleep": 0x5cf2150, "Future$GT$4poll": 0x5cf2d30,
    "drop_slow17h6db1": 0x5ce8da0, "drop_slow17h4cf4": 0x5ce86d0,
    "34panic_const_async_fn_resumed_panic": 0x1681e80,
    "28panic_const_async_fn_resumed": 0x1681e60,
    "TryFromFloatSecsError": 0x1689370, "9panic_fmt": 0x1680e80,
    "16panic_in_cleanup": 0x1680cab,
}
LOCATIONS = {
    2: (b"/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/core/src/time.rs", 962, 23),
    4: (b"base/src/lu.rs", 63, 46),
    5: (b"base/src/lu.rs", 75, 5),
    6: (b"base/src/lu.rs", 74, 57),
}


def require(condition, why):
    if not condition:
        raise ValueError(why)


def digest(blob):
    return sha256(blob).hexdigest()


def switches(words, base, obj, fdes):
    # The second set of four offsets uses its own table as the PC base.
    jumps = obj["jump_rela"]
    offsets = []
    for i, row in enumerate(jumps):
        require(row["offset"] == 4*i and row["kind"] == 2 and
                row["symbol"] == ".text." + obj["symbol"], "jump relocation")
        offsets.append(row["addend"] - 4*(i%4))
    delta = offsets[1] - offsets[0]
    for i in range(len(words)-len(jumps)+1):
        if words[i+1] - words[i] != delta:
            continue
        table = base + 4*i
        start = table + words[i] - offsets[0]
        if start not in fdes or fdes[start]["end"] != start + obj["size"]:
            continue
        if all(table + (j//4)*16 + words[i+j] == start + off
               for j, off in enumerate(offsets)):
            yield start, table


def drop_groups(text):
    prior = HERE.parent / "RE-002-node115-tokio-delay-drops-link"
    groups, sleeps = [], []
    for row in json.loads((prior / "linked-comparison.json").read_bytes())["records"]:
        template = row["builds"][0]["template"]
        if template == "sleep":
            require(digest(text(row["start"], 96)) == row["sha256"], "sleep witness")
            sleeps.append(row["start"])
        if template != "wait":
            continue
        start = row["start"]
        body = text(start, 114)
        require(row["length"] == 114 and digest(body) == row["sha256"], "wait witness")
        fields = row["builds"][0]["fields"]
        timer, = {target for _, k, _, target, _ in fields if k == 4 and target < start}
        groups.append((start, timer))
    require(len(groups) == 10, "wait population")
    return sorted(groups), sorted(sleeps)


def context(elf, rel, text, ro, base, fdes):
    relro = elf.get_section_by_name(".data.rel.ro")
    data = relro.data()
    got_section = elf.get_section_by_name(".got")
    got_base = got_section["sh_addr"]
    locs = {k: [] for k in LOCATIONS}
    got = {}
    for p, dest in sorted(rel.items()):
        if dest in CALLEES.values():
            require(got_base <= p < got_base + got_section["sh_size"], "GOT range")
            require(dest in fdes and dest not in got, "non-unique GOT")
            got[dest] = p
        i = p - relro["sh_addr"]
        if 0 <= i <= len(data)-24 and base <= dest < base + len(ro):
            n, line, col = struct.unpack_from("<QII", data, i+8)
            for k, (name, l, c) in LOCATIONS.items():
                if (n, line, col) == (len(name), l, c) and ro[dest-base:dest-base+n] == name:
                    locs[k].append(p)
    require([len(locs[k]) for k in LOCATIONS] == [11, 10, 10, 10], "location counts")
    # Disjoint duration failure in another FDE. Resolve both LEAs and panic_fmt.
    witness = 0x158ea55
    body = text(witness, 25)
    require(body[:3] == b"\x48\x8d\x3d" and body[7:10] == b"\x48\x8d\x15"
            and body[19:21] == b"\xff\x15", "duration failure")
    def target(off):
        return witness + off + 4 + struct.unpack_from("<i", body, off)[0]
    fmt = target(3)
    require(ro[fmt-base:fmt-base+2] == b"\xc0\0" and target(10) == locs[2][0]
            and target(21) == got[CALLEES["9panic_fmt"]], "format witness")
    plt = elf.get_section_by_name(".plt")
    rela = elf.get_section_by_name(".rela.plt")
    symbols = elf.get_section(rela["sh_link"])
    resume, = [r["r_offset"] for r in rela.iter_relocations()
               if r["r_info_type"] == 7 and symbols.get_symbol(r["r_info_sym"]).name == "_Unwind_Resume"]
    stubs = plt.data()
    addr = plt["sh_addr"]
    unwind, = [addr+i for i in range(0, len(stubs), 16)
               if stubs[i:i+2] == b"\xff\x25" and
               addr+i+6+struct.unpack_from("<i", stubs, i+2)[0] == resume]
    return got, locs, fmt, unwind


def placement(start, table, groups, sleeps, ctx):
    got, locs, fmt, unwind = ctx
    rank = bisect_right([a for a, _ in groups], start)
    wait, timer = groups[rank]
    sleep = sleeps[bisect_right(sleeps, start)]
    require(start < sleep < timer < wait, "drop ordering")
    # The last preceding time.rs record belongs to this lu.rs group.
    core = locs[2][bisect_right(locs[2], locs[4][rank])-1]
    require(core < locs[4][rank] < locs[5][rank] < locs[6][rank], "location order")
    def resolve(row):
        s = row["symbol"]
        if row["kind"] == 9:
            dest, = [v for k, v in CALLEES.items() if k in s]
            return got[dest]
        if row["kind"] == 4:
            if s == "_Unwind_Resume":
                return unwind
            if "runtime..Timer" in s:
                return timer
            if "sleep..Sleep" in s:
                return sleep
            require("timer..wait" in s, "drop symbol")
            return wait
        require(row["kind"] == 2, "relocation kind")
        if s.startswith(".rodata."):
            return table
        if s.startswith(".Lanon.") and s.endswith(".0"):
            return fmt
        require(s.startswith(".data.rel.ro."), "location symbol")
        key = int(s.split(".")[-1])
        return core if key == 2 else locs[key][rank]
    return resolve


def link(body, start, fields):
    buf = bytearray(body)
    end = 0
    for p, k, symbol, addend in fields:
        require(k in (2, 4, 9) and end <= p <= len(body)-4 and
                body[p:p+4] == bytes(4), "invalid relocation")
        struct.pack_into("<i", buf, p, symbol + addend - (start+p))
        end = p+4
    return bytes(buf)


def replay():
    blob = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(blob) == SHA, "artifact digest")
    elf = ELFFile(BytesIO(blob))
    fdes = {f["start"]: f for f in eh_frame_records(blob)[1]}
    rodata = elf.get_section_by_name(".rodata")
    base, ro = rodata["sh_addr"], rodata.data()
    words = array("i", ro)
    require(sys.byteorder == "little" and words.itemsize == 4, "i32 host")
    objects = json.loads((SOURCE / "records.json").read_bytes())["objects"]
    bundle = (SOURCE / "bodies.bin").read_bytes()
    candidates = sorted((a, t, mode) for mode, obj in objects.items()
                        for a, t in switches(words, base, obj, fdes))
    require(len({a for a, _, _ in candidates}) == len(candidates) == 6, "switch census")
    t = elf.get_section_by_name(".text")
    def text(a, n):
        i = a - t["sh_addr"]
        require(0 <= i <= t["sh_size"]-n, "text range")
        return blob[t["sh_offset"]+i:t["sh_offset"]+i+n]
    rel = {r["r_offset"]: r["r_addend"] for r in
           elf.get_section_by_name(".rela.dyn").iter_relocations() if r["r_info_type"] == 8}
    ctx = context(elf, rel, text, ro, base, fdes)
    groups, sleeps = drop_groups(text)
    rows, output = [], b""
    for start, table, mode in candidates:
        obj = objects[mode]
        off, size = obj["offset"], obj["size"]
        body = bundle[off:off+size]
        require(digest(body) == obj["sha256"], "source hash")
        resolve = placement(start, table, groups, sleeps, ctx)
        fields = [[r["offset"], r["kind"], resolve(r), r["addend"]] for r in obj["relocations"]]
        linked = link(body, start, fields)
        native = text(start, size)
        require(linked == native, "linked body")
        lsda = fdes[start]["lsda"]
        except_bytes = bytes.fromhex(obj["lsda"])
        require(blob[lsda:lsda+len(except_bytes)] == except_bytes, "LSDA")
        rows.append(dict(start=start, mode=mode, size=size, table=table, lsda=lsda,
                         fields=fields, offset=len(output), sha256=digest(linked),
                         before=sum(x == y for x, y in zip(body, native))))
        output += linked
    return dict(target_sha256=SHA, records=rows), output


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    records, image = replay()
    print(HERE.name, SHA)
    for row in records["records"]:
        print(hex(row["start"]), hex(row["table"]), row["mode"], len(row["fields"]),
              row["before"], "->", row["size"], "LSDA", hex(row["lsda"]))
    for name, data in [("records.json", (json.dumps(records, indent=2, sort_keys=True)+"\n").encode()),
                       ("linked.bin", image)]:
        path = HERE / name
        if args.write:
            path.write_bytes(data)
        require(path.read_bytes() == data, name)
