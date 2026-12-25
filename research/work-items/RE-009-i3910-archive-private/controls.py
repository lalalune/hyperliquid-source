"""Negative controls for the static archive comparison."""
from copy import deepcopy
import json

from compare import (
    DEST, END, HERE, START, compare, flow, frame_from, native_calls, place,
    require, unwind, compare_slices, decode, INVERSE, check_data, witnesses,
    matches, digest, role, cargo_names,
)


def rejected(check, *args):
    try:
        check(*args)
    except ValueError:
        return
    raise ValueError(f"{check.__name__} accepted damaged input")


def main():
    image = unwind.load_target()
    native = image.body(START, END - START)
    original = (HERE / "unplaced.bin").read_bytes()
    rec = json.loads((HERE / "records.json").read_bytes())["subject"]
    _, placed, _ = compare(image, native, rec, original)
    fields = rec["relocations"]
    for n, field in enumerate(fields):
        bad = deepcopy(fields)
        bad[n]["kind"] = 9 if field["kind"] == 4 else 4
        rejected(place, original, bad)
        bad = deepcopy(fields)
        bad[n]["addend"] += 1
        rejected(place, original, bad)
        bad = deepcopy(fields)
        bad[n]["offset"] += 1
        rejected(place, original, bad)
        bad = deepcopy(fields)
        bad[n]["symbol"] = "unidentified"
        rejected(place, original, bad)
    print("Rejected", len(fields) * 4, "compiler field changes (kind, addend, offset, symbol)")
    for pc, label in native_calls(native).items():
        shift = pc + (1 if DEST[label][1] == 4 else 2)
        altered = bytearray(native)
        altered[shift] ^= 1
        rejected(native_calls, bytes(altered))
    print("Rejected", len(fields), "native call redirections")
    rejected(place, original, fields[:-1])
    rejected(place, original, fields + fields[-1:])
    rejected(compare, image, native, rec, original[:-1])
    print("Rejected missing and duplicate fields and truncated compiler body")
    # Flipping the stale-height predicate still yields a legal internal branch.
    # The same two destinations now carry the wrong unsigned relation.
    altered = bytearray(native)
    k = 0x5828B42 - START
    require(altered[k] == 0x73, "expected jae")
    altered[k] ^= 1
    rejected(compare, image, bytes(altered), rec, original)
    # Change just the LSDA relation, rerouting writer failure to the release panic path.
    ref = frame_from(rec["unwind"])
    calls = native_calls(placed)
    pc, = (off for off, label in calls.items() if label == "writer")
    panic, = (off for off, label in calls.items() if label == "panic")
    changed = deepcopy(ref)
    j, = (j for j, (begin, length, _, _) in enumerate(changed["sites"])
          if begin <= pc < begin + length)
    start, size, _, action = changed["sites"][j]
    changed["sites"][j] = start, size, panic, action
    rejected(flow, placed, calls, changed)
    print("Rejected inverted stale-height branch and changed writer unwind destination")
    # All of these preserve the control graph, field count and body length.
    # They affect arguments, ownership or the condition saved across calls.
    mutations = {
        0x182: (0x74, 0x7c),  # writer receives archive instead of row
        0x2dd: (0x01, 0x00),  # named serializer becomes compact
        0x30c: (0x90, 0x78),  # io error receives key pointer
        0x33d: (0x08, 0x30),  # XOR instead of OR
        0x351: (0x98, 0x78),  # key pointer reused as length
        0x363: (0xf6, 0xe4),  # value length instead of capacity
        0x396: (0x10, 0x18),  # wrong allocation size
    }
    for off, (old, new) in mutations.items():
        altered = bytearray(native)
        require(altered[off] == old, "operand control precondition")
        altered[off] = new
        bad = bytes(altered)
        rejected(compare_slices, decode(bad, START), decode(placed, START),
                 native_calls(bad), calls, INVERSE)
    print("Rejected", len(mutations), "operand-only changes using middle def-use slices")
    for selector in (0x1c800000, 0x1fffe5, 0x1fe00000):
        altered = bytearray(native)
        at = altered.index(selector.to_bytes(4, "little"))
        altered[at] ^= 1
        rejected(witnesses, bytes(altered), placed)
    helper, = (r["object"] for r in json.loads((HERE / "records.json").read_bytes())["helpers"]
               if r["start"] == "0x58287c0")
    for key in ("message", "path", "location"):
        bad = deepcopy(helper["pc32"])
        bad[key] = "Z" + bad[key][1:]
        rejected(check_data, bad)
    bad = deepcopy(helper["pc32"])
    bad["file_ref"]["addend"] = 1
    rejected(check_data, bad)
    print("Rejected three mask mutations and four changes to the write data or its reference")
    changed = deepcopy(rec)
    changed["relocations"][0]["symbol"] += ".changed"
    rejected(cargo_names, rec, changed)
    changed = deepcopy(rec)
    changed["relocations"][0]["offset"] += 1
    rejected(cargo_names, rec, changed)
    original = deepcopy(helper)
    altered = deepcopy(helper)
    altered["symbols"][0] = altered["symbols"][0][:-17] + "a" * 16 + "E"
    rejected(cargo_names, original, altered)  # section reference was unchanged
    print("Rejected symbol, offset and inconsistent checkout renaming")
    for trial in json.loads((HERE / "rejected.json").read_bytes()):
        r = trial["object"]
        blob = bytes.fromhex(trial["hex"])
        require(digest(blob) == r["body_sha256"] and len(blob) == r["size"],
                "historical trial identity")
        m = matches(blob, r["relocations"], native)
        require(m["raw_equal"] == trial["raw"] and m["outside_equal"] == trial["outside"]
                and m["outside_equal"] < m["outside_total"], "negative comparison")
        require(unwind.differences(frame_from(r["unwind"]), image.frame(START)) == trial["unwind"],
                "negative frame comparison")
        refused = []
        for x in r["relocations"]:
            try:
                role(x["symbol"])
            except ValueError:
                refused.append(x["symbol"])
        require(len(refused) == 1 and "18handle_alloc_error" in refused[0], "wrong OOM binding")
        rejected(place, blob, r["relocations"])
        print(f'Rejected prior {len(blob)}-byte vec! candidate, {trial["raw"]} raw, '
              f'{trial["outside"]} outside RELA and the wrong allocation helper')



if __name__ == "__main__":
    main()
