"""Run from root with PYTHONPATH=tools python3 -B."""
from pathlib import Path
import hashlib
import runpy
import subprocess as sp
import tempfile
from collections import Counter

import vault_amount_helper115 as v

here = Path(__file__).resolve().parent
base = runpy.run_path(str(here.parent/"returning-total/replay.py"))
image = v.load_image()
maps = [(v.MAP1, v.PROBE1), (v.MAP2, v.PROBE2)]


def trace(h):
    for _, probe in maps:
        del h.machine.calls[probe]
        h.machine.real |= {probe}
    return h


def table(mem, which, ctrl, tags, buckets):
    mem.write(v.MAP_BASE[which]+24, 8, ctrl)
    mem.write(v.MAP_BASE[which]+32, 8, len(buckets)-1)
    mem.put_bytes(ctrl, bytes(tags + tags[:16]))
    for i, row in enumerate(buckets, 1):
        mem.write(ctrl-i*8, 8, row)


def build(source, inputs, expected, level, mutation=None):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        for name in ("amount.rs", "lib.rs"):
            text = (base["src"].parent/name).read_text()
            if mutation and name == "amount.rs":
                if not (text.count(mutation[0]) == 1):
                    raise AssertionError()
                text = text.replace(*mutation)
            (root/name).write_text(text)
        flags = ["rustc", "--edition=2021", "-C", f"opt-level={level}"]
        sp.run(flags + ["--crate-name=weights", "--crate-type=rlib", "lib.rs"], cwd=root, check=True)
        sp.run(flags + [source, "--extern", "weights=libweights.rlib", "-o", "probe"], cwd=root, check=True)
        out = sp.check_output([root/"probe"], input="".join(inputs), text=True)
        diff = sum(a != b for a, b in zip(out.splitlines(), expected, strict=True))
        print(level, mutation, len(expected), "differences", diff, hashlib.sha256(out.encode()).hexdigest())
        if not (bool(diff) == bool(mutation)):
            raise AssertionError()


if __name__ == "__main__":
    h = trace(v.Harness(image))
    m = h.machine
    mem = m.memory
    inputs, expected = [], []
    for which, probe in maps:
        rows = base["window"](*image.exact_fde(which), *image.exact_fde(which))
        if not (("call", hex(probe)) in rows.values()):
            raise AssertionError()
        base["window"](*image.exact_fde(probe), *image.exact_fde(probe))
        counts = Counter()
        for seed in range(64):
            key = bytes((seed+i*13) % 256 for i in range(20))
            hashed = v.siphash13(*v.HASH_WORDS[which], key)
            start, tag = hashed & 63, hashed >> 57
            for mode in ("hit", "miss", "deleted", "empty", "wrong-tag", "bounds", "late-bounds"):
                mem.reset(v.USED)
                mem.statics[v.SLOT_BOUNDS] = v.MARK_BASE + v.SLOT_BOUNDS
                mem.put_bytes(v.KEYBUF, key)
                addr, entries, ctrl = v.MAP_BASE[which], v.ARENA, v.ARENA+8192
                for off, word in zip((8, 16, 56, 64), (entries, 20, *v.HASH_WORDS[which])):
                    mem.write(addr+off, 8, word)
                tags, buckets = [255]*64, [20]*64
                keys = []
                for i in range(20):
                    other = bytearray(key)
                    if i != seed % 20 or mode == "miss":
                        other[i] ^= 128
                    keys.extend(other)
                    mem.put_bytes(entries+i*v.MAP_STRIDE[which]+v.MAP_KEY_AT[which], bytes(other))
                # First two groups have only deleted lanes and tag collisions.
                for i in range(32):
                    tags[(start+i)&63] = 128
                for i in range(20):
                    slot = (start+i)&63
                    tags[slot], buckets[slot] = tag, (seed+i+1) % 20
                tags[(start+19)&63] = 128
                hit = (start+48+15)&63
                tags[hit], buckets[hit] = tag, seed % 20
                if mode == "deleted":
                    tags[start] = 128
                if mode == "empty":
                    tags[start] = 255
                if mode == "wrong-tag":
                    tags[hit] ^= 1
                if mode in ("bounds", "late-bounds"):
                    slot = start if mode == "bounds" else (start+1)&63
                    buckets[slot] = 20
                    if mode == "late-bounds":
                        buckets[start] = seed % 20
                table(mem, which, ctrl, tags, buckets)
                h.log = []
                try:
                    result = m.run(which, {v.RDI: addr, v.RSI: v.KEYBUF})
                    locations = {entries+i*v.MAP_STRIDE[which]: str(i) for i in range(20)}
                    answer = locations[result] if result else "miss"
                except v.Panicked:
                    if not (h.log == [("bounds", 20, 20)]):
                        raise AssertionError()
                    answer = "bounds"
                want = {"bounds": "bounds", "empty": "miss", "wrong-tag": "miss", "miss": "miss"}
                if not (answer == want.get(mode, str(seed % 20))):
                    raise AssertionError((mode, seed, answer))
                counts[mode] += 1
                inputs.append(" ".join(map(str, [hashed, *key, *keys, *buckets, *tags, *tags[:16]]))+"\n")
                expected.append(answer)
                if seed == 0:
                    print(hex(which), mode, hex(hashed), hex(start), hex(hit), answer)
        print(hex(which), counts)
    for level in (0, 3):
        build(here/"probe.rs", inputs, expected, level)
    for mutant in [("start + step", "start + 16"), ("contains(&0xff)", "contains(&0x80)"),
                   ("row.key == *key {", "row.key[..16] == key[..16] {")]:
        build(here/"probe.rs", inputs, expected, 3, mutant)
