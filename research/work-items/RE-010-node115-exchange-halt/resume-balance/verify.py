"""Cross-check the HIP-3 resume set's balancing calls and panic payloads."""
import itertools
import re
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"resume-tracking"))
from replay import fdes, sha, body, compare, data, elf, root, run, section

# Use objects left by the two resume-tracking replays.
obj, = (root/"target/release/deps").glob("*coll_lib-*cgu.0*.o")
raw = obj.read_bytes()
parts = {}
for line in run("objdump", "-h", obj).splitlines():
    fields = line.split()
    if len(fields) > 5 and fields[0].isdigit():
        size, offset = int(fields[2], 16), int(fields[5], 16)
        parts[fields[1]] = raw[offset:offset+size]
relocs = run("objdump", "-r", obj)
path = parts[".rodata.str1.1"]
assert path.endswith(b"/btree/node.rs\0")
sym, = [line.split()[-1] for line in run("objdump", "-t", obj).splitlines()
        if " O .rodata.str1.1" in line and line.startswith("0"*16)]
dyn = {int(line.split()[0], 16): line.split()[2:] for line in run("readelf", "-rW", elf).splitlines()
       if re.match(r"^[0-9a-f]{16} ", line)}
slots = {"memmove": 0x64df568, "memcpy": 0x64df508, "_rjem_sdallocx": 0x64df4a0,
         "5panic": 0x64df730, "9panic_fmt": 0x64df6b8}
for name, slot in slots.items():
    entry = dyn[slot]
    if name.startswith("mem"):
        assert entry[0] == "R_X86_64_GLOB_DAT" and entry[2].startswith(name+"@")
    else:
        assert entry == ["R_X86_64_RELATIVE", {0x64df4a0:"635de30", 0x64df730:"1680e60",
                                              0x64df6b8:"1680e80"}[slot]]
    print(name, hex(slot), *entry)


def payload(symbol, va):
    expected = parts[symbol]
    if symbol.startswith(".rodata."):
        assert 0 < va < 0x1418254
        actual = data[va:va+len(expected)]
    else:
        assert symbol.startswith(".data.rel.ro.") and 0x63f2ba0 <= va < 0x64eea20
        records = relocs.split(f"RELOCATION RECORDS FOR [{symbol}]:")[1].split("\n\n")[0]
        assert records.splitlines()[2].split() == ["0"*16, "R_X86_64_64", sym]
        assert len(expected) == 24 and expected[:8] == bytes(8)
        assert dyn[va] == ["R_X86_64_RELATIVE", "4344f8"]
        p = int(dyn[va][1], 16)
        n, line, column = struct.unpack("<QII", expected[8:])
        assert n == len(path)-1 and data[p:p+n] == path[:-1]
        print("Location", hex(va), hex(p), path[:-1], line, column)
        expected = struct.pack("<Q", p)+expected[8:]
        actual = struct.pack("<Q", p)+data[va-8192+8:va-8192+24]
    assert actual == expected
    assert actual[:-1]+bytes([actual[-1]^1]) != expected
    print("payload", hex(va), actual.hex())


rows = [
    ("remove_leaf_kv17h", 0x1d4c230, 0x4d1ba20),
    ("merge_tracking_child_edge17h", 0x1cc9c80, 0x4ca0b00),
    ("bulk_steal_left17h", 0x1cbc1b0, 0x4c92c00),
    ("bulk_steal_right17h", 0x1cc3340, 0x4c98ed0),
]
bindings = {".text."+section(token)[0]: (a,b) for token,a,b in rows[1:]}
payloads = {}
choices = {}
for token, a, b in rows[1:]+rows[:1]:
    candidate = section(token)
    ref, _ = body(a)
    pairs = []
    for off, kind, symbol in candidate[2]:
        if kind == "R_X86_64_PLT32":
            pair = bindings[symbol]
        elif kind == "R_X86_64_GOTPCREL":
            slot, = [v for k,v in slots.items() if symbol.endswith(k)]
            pair = (slot, slot)
        else:
            assert kind == "R_X86_64_PC32"
            first = a+off+4+struct.unpack_from("<i", ref, off)[0]
            # Deltas come from the separate parent removal panic sites.
            delta = 0x913418-0x5cd788 if symbol.startswith(".rodata.") else 0x649a528-0x641fb30
            pair = (first, first+delta)
            assert payloads.setdefault(symbol, pair) == pair
            for dest in pair:
                payload(symbol, dest)
        pairs.append(pair)
    compare(a, candidate, [p[0] for p in pairs])
    if token != "remove_leaf_kv17h":
        # Find all matching callees without consulting leaf call operands.
        _, template, fields = candidate
        matches = []
        trials = 0
        for start, end in fdes.items():
            if end-start != len(template) or not 0x1419300 <= start < 0x63f1ba0:
                continue
            trials += 1
            linked = bytearray(template)
            for (o, _, _), (_, dest) in zip(fields, pairs, strict=True):
                struct.pack_into("<i", linked, o, dest-start-o-4)
            if linked == data[start-4096:end-4096]:
                matches.append(start)
        print(token, trials, "FDE candidates", [hex(x) for x in matches])
        assert len(matches) == 2 and b in matches
        choices[".text."+candidate[0]] = matches
    else:
        old = Path("research/work-items/RE-002-node115-btree-strides/linked-code.bin")
        prior = old.read_bytes()[81692:81692+1539]
        assert sha(prior) == "e807335f3e3c5e32c695b3883f711d9a71f1a81433da72f04279e083bdbf9356"
        want, _ = body(b)
        partial = bytearray(candidate[1])
        for (off, kind, _), (_, dest) in zip(candidate[2], pairs, strict=True):
            if kind != "R_X86_64_PLT32":
                struct.pack_into("<i", partial, off, dest-b-off-4)
        assert partial == prior
        print("previous", sha(prior), "differences",
              [i for i in range(len(want)) if prior[i] != want[i]])
        winners = []
        for trial in itertools.product(*choices.values()):
            destinations = dict(zip(choices, trial, strict=True))
            placed = partial.copy()
            for off, kind, symbol in candidate[2]:
                if kind == "R_X86_64_PLT32":
                    struct.pack_into("<i", placed, off, destinations[symbol]-b-off-4)
            diff = [i for i in range(len(want)) if placed[i] != want[i]]
            print("trial", [hex(x) for x in trial], sha(placed), diff)
            if not diff:
                winners.append(destinations)
        assert winners == [{name: pair[1] for name,pair in bindings.items()}]
    compare(b, candidate, [p[1] for p in pairs])
print("distinct compiler data symbols", len(payloads))
