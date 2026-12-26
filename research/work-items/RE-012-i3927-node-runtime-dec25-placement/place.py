"""Replay ten node-runtime placements without running #115. MIT."""
import importlib.util
import json
import struct
from pathlib import Path

HERE = Path(__file__).resolve().parent
PACKETS = (
    "RE-009-i3910-storage-dec25-engines",
    "RE-009-i3910-storage-dec25-upload-check",
    "RE-009-i3910-storage-dec25-bootstrap-finish",
    "RE-012-i3927-node-runtime-dec25-wave3",
    "RE-012-i3927-node-runtime-dec25-wave4",
    "RE-009-i3910-storage-dec25-nv-reader",
    "RE-009-i3910-storage-dec25-gossip-rpc",
    "RE-012-i3927-node-runtime-dec25-wave5",
)
# The three Arc calls use a slot measured against #115. The two Display
# implementations share an address, but their symbols require different slots.
ARC_DROP = "_ZN5alloc4sync16Arc$LT$T$C$A$GT$9drop_slowE"
DISPLAY = {
    "_RNvXsd_NtNtNtCsgEmfK2I1SDS_4core3fmt3num3impyNtB9_7Display3fmt": "u64",
    "_RNvXsi_NtNtNtCsgEmfK2I1SDS_4core3fmt3num3impjNtB9_7Display3fmt": "usize",
}


def verifier(packet):
    spec = importlib.util.spec_from_file_location("original", HERE.parent / packet / "verify.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def got_slots(elf):
    """Index internal addresses and imported names separately."""
    got = elf.sec[".got"]
    dyn = elf.sec[".dynsym"]
    strings = elf.rows[dyn[6]][4]
    slots = {}
    for addr, info, addend in elf.rela(".rela.dyn"):
        if not got[3] <= addr < got[3] + got[5]:
            continue
        if info == 8:  # R_X86_64_RELATIVE
            key = addend
        elif info & 0xffffffff == 6:  # R_X86_64_GLOB_DAT
            index = dyn[4] + (info >> 32) * dyn[9]
            key = elf.name(strings + struct.unpack_from("<I", elf.b, index)[0])
        else:
            continue
        slots.setdefault(key, []).append(addr)
    return slots


def resolve(field, site, slots):
    kind = field["kind"]
    if field["offset"] != site["offset"] or field["width"] != 4 or field["addend"] != -4:
        raise ValueError("unexpected relocation geometry")
    if kind == 22:
        if field.get("relaxation") != "gottpoff-ie-le" or not site["destination"].startswith("fs-"):
            raise ValueError("expected TLS initial-exec to local-exec relaxation")
        return int(site["destination"][2:], 0)
    dest = int(site["destination"], 16)
    if kind in (2, 4):  # PC32 and PLT32
        return dest
    if kind != 9:
        raise ValueError("unexpected relocation kind")
    if site["symbol"] in slots:
        addr, = slots[site["symbol"]]
        if addr != dest:
            raise ValueError("wrong imported slot")
        return addr
    options = slots[dest]
    if site["symbol"] == ARC_DROP and dest == 0x5A8C0F0:
        addr = 0x64E6EB0
    elif site["symbol"] in DISPLAY:
        # Independent formatter evidence from the invalid UTF-8 path.
        path = HERE.parent / "RE-009-i3910-link41/prediction.json"
        display = json.loads(path.read_bytes())["display"]
        if dest != int(display["shared_body"], 16):
            raise ValueError("wrong Display implementation")
        addr = int(display[DISPLAY[site["symbol"]]], 16)
    else:
        addr, = options
    if addr not in options:
        raise ValueError("selected slot does not refer to the recorded destination")
    return addr


def place(body, start, fields):
    """Write only the declared displacements and the TLS relaxations."""
    out = bytearray(body)
    end = 0
    for field in fields:
        pos, address = field["offset"], field["address"]
        tls = field["kind"] == 22
        if pos - (3 if tls else 0) < end or body[pos:pos + 4] != bytes(4):
            raise ValueError("overlapping, truncated or nonempty field")
        if tls:
            # mov disp32(%rip), %r14 -> mov $tpoff, %r14
            if body[pos - 3:pos] != bytes.fromhex("4c8b35"):
                raise ValueError("unexpected initial-exec instruction")
            out[pos - 3:pos] = bytes.fromhex("49c7c6")
        value = address if tls else address - (start + pos + 4)
        struct.pack_into("<i", out, pos, value)
        end = pos + 4
    return bytes(out)


def replay():
    first = verifier(PACKETS[0])
    image = first.Elf(first.TARGET)
    if first.sha(image.b) != first.TARGET_SHA256:
        raise ValueError("unexpected node image")
    slots = got_slots(image)
    blob, rows = bytearray(), []
    for packet in PACKETS:
        original = verifier(packet)
        doc, bodies = original.committed()
        for r in doc["records"]:
            body = bodies[r["key"]][0]
            fields = [dict(offset=f["offset"], kind=f["kind"], address=resolve(f, s, slots))
                      for f, s in zip(r["relocations"], r["sites"], strict=True)]
            placed = place(body, r["start"], fields)
            target = image.read(r["start"], r["length"])
            if placed != target or first.sha(body) != r["source_body_sha256"]:
                raise ValueError("body mismatch: " + r["id"])
            rows.append(dict(id=r["id"], start=r["start"], end=r["end"], length=len(body),
                             source_offset=len(blob), object_offset=r["source_offset"], original=packet, object_sha256=first.sha(body),
                             source_body_sha256=first.sha(placed), target_body_sha256=first.sha(target),
                             raw_equal_before=sum(a == b for a, b in zip(body, target)),
                             raw_equal_after=len(placed), relocations=[], placements=fields))
            blob.extend(placed)
        # Replay each original verifier, including the shared wave 4 object.
        if original.analyse(bodies, image)[1] != doc["records"]:
            raise ValueError("original evidence changed: " + packet)
    return bytes(blob), dict(target_sha256=first.TARGET_SHA256, records=rows)


if __name__ == "__main__":
    blob, doc = replay()
    if blob != (HERE / "placed.bin").read_bytes() or doc != json.loads((HERE / "comparison.json").read_bytes()):
        raise SystemExit("stale placement")
    for row in doc["records"]:
        print(hex(row["start"]), row["raw_equal_before"], "->", row["raw_equal_after"])
