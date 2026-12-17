"""Named and compact L1 action bodies and the digest at the recovery call."""
import hashlib
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-005-node115-action-signing"))
import verify as signing

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
require = signing.require
# In wire order. Each decimal offset is relative to the payload after the tag.
# s and n are strings and optional strings, a and v are addresses and optional
# addresses, h is 32 bytes. w, u and i are u32, u64 and i64. ? is an optional
# u64. b, o, z and r are a bool, operation, abstraction and role.
LAYOUTS = {
    0: "", 5: "", 6: "s0", 7: "s16 s40 u64 u72 ?0", 15: "s0", 18: "?0",
    19: "s0", 22: "s0", 23: "v0", 26: "s0", 31: "a24 n0", 32: "a8 b28 u0",
    33: "a48 b68 s0 s24", 35: "w8 u0", 37: "w8 b12 i0", 38: "w24 s0",
    39: "w4 b8 w0", 42: "a8 u0", 43: "a2 b0 b1", 44: "a8 b28 u0",
    47: "a48 a68 u32 u40 h0", 55: "s0 s24 s48 s72", 56: "o24 u16 ?0",
    57: "a16 u0 u8", 58: "a8 u0", 59: "u0 b8", 64: "", 65: "b0",
    66: "u0 v8", 70: "u0 a8", 71: "a48 v68 ?0 ?16 u32 u40", 72: "",
    74: "o32 u24 s0", 78: "z0", 80: "u40 s16 ?0", 81: "s0 s24 s48 s72 s96 s120 u144",
    82: "s0 u24 b32", 84: "u0 r8", 91: "u0",
}
SIGNED = (-2**63, -2**31-1, -2**31, -32769, -32768, -129, -128, -33, -32,
          -1, 0, 1, 127, 128, 255, 256, 65535, 65536, 2**32-1, 2**32, 2**63-1)
UNSIGNED = (0, 127, 128, 255, 256, 65535, 65536, 2**64-1)


def setup(index, case, mutate=None):
    buf = bytearray(512)
    objects = []
    for j, item in enumerate(LAYOUTS[index].split()):
        k, pos = item[0], int(item[1:])
        n = case + int(mutate == j)
        if k in ("s", "n"):
            if k == "n" and n == 0:
                struct.pack_into("<Q", buf, pos, 1 << 63)
                continue
            text = (f"v{j}π{n}" if n else "").encode()
            if n == 1 and k == "n":
                text = b""
            ptr = signing.STR+j*64
            struct.pack_into("<3Q", buf, pos, len(text), ptr, len(text))
            objects.append((ptr, text))
        elif k in ("a", "v", "h"):
            if k == "v":
                buf[pos] = n & 1
                pos += 1
            length = 32 if k == "h" else 20
            buf[pos:pos+length] = bytes(range(n+j, n+j+length))
        elif k in ("b", "r"):
            buf[pos] = (n >> (1 if index == 43 and j == 2 else 0)) & 1
            if mutate == j:
                buf[pos] = 1 - ((case >> (1 if index == 43 and j == 2 else 0)) & 1)
        elif k == "w":
            struct.pack_into("<I", buf, pos, UNSIGNED[(n+j) % 8] & 0xffffffff)
        elif k == "u":
            value = signing.NONCE if index == 81 and mutate != j else UNSIGNED[(n+j) % 8]
            struct.pack_into("<Q", buf, pos, value)
        elif k == "i":
            struct.pack_into("<q", buf, pos, SIGNED[n])
        elif k == "?":
            bit = (j-1 if index == 71 else 0)
            present = 1 - ((case >> bit) & 1) if mutate == j else (n >> bit) & 1
            struct.pack_into("<QQ", buf, pos, present, UNSIGNED[(n+j) % 8])
        elif k in ("o", "z"):
            buf[pos] = n % (4 if k == "o" else 5)
        else:
            raise ValueError(item)
    return buf, objects


def probes(image, oracle):
    arms = [r for r in signing.rows(HERE.parent/"RE-010-action-serialize-tag-dispatch-115/arms.tsv")
            if int(r["fde_start"], 16) == signing.DISPATCH]
    routes = list(signing.routes(image))
    records, bindings, mutations = [], [], []
    for index, layout in LAYOUTS.items():
        arm = arms[index]
        start = int(arm["serializer_call"], 16)
        end = image.exact_fde(start)[1]
        require(routes[index][3] in ("Agent", "AgentSendAsset"), "wrong signing route")
        require(int(arm["index"]) == index, "serializer index")
        buf, objects = setup(index, 7)
        oracle.wire(index, buf, objects, True, False)
        mem = oracle.rig.m.memory
        mem.log = []
        wire = oracle.wire(index, buf, objects, True, False)
        events = [(off-8, size) for k, off, size in mem.log if k == "r" and 8 <= off < 240]
        mem.log = None
        reads = ",".join(f"{off}/{size}" for off, size in events)
        bindings.append((index, arm["wire_name"], arm["arm"], hex(start), hex(end),
                         layout or "-", reads or "-"))
        for j, item in enumerate(layout.split()):
            changed = oracle.wire(index, *setup(index, 7, j), True, False)
            require(wire != changed, ("unobserved field", index, j))
            mutations.append((index, j, item, changed))
        for case in range(len(SIGNED) if index == 37 else 8 if layout else 1):
            buf, objects = setup(index, case)
            compact = oracle.wire(index, buf, objects, False, False)
            wire = oracle.wire(index, buf, objects, True, False)
            require(wire.startswith("8") and arm["wire_name"].encode() in bytes.fromhex(wire[:112]),
                    ("name", index, case))
            if case == 0:
                for mode, expected in ((True, wire), (False, compact)):
                    require(oracle.wire(index, buf, objects, mode, True) == expected, "data mode")
            digests = []
            for multi in (False, True):
                status, calls = oracle.dispatch(index, buf, objects, 3, multi, 0)
                require(status == 0x1a2 and len(calls) == 1, ("guard", index, case, multi))
                prefix = b""
                if multi:
                    prefix = b"\x93" + b"".join(b"\xd9\x2a0x"+bytes(range(b, b+20)).hex().encode()
                                                for b in (21, 41))
                preimage = prefix + bytes.fromhex(wire) + struct.pack(">QB", signing.NONCE, 0)
                require(oracle.rig.updates[0] == preimage, ("preimage", index, case, multi))
                digests.append(calls[0])
            records.append((index, case, compact, wire, *digests))
        print(index, arm["wire_name"], len(records), flush=True)
    return {"layouts.tsv": ("index name arm start end layout reads", bindings),
            "actions.tsv": ("index case compact named direct payload", records),
            "changed.tsv": ("index field native named", mutations)}


def main():
    print(HERE.name, TARGET, flush=True)
    image = signing.model.load_image(expected=TARGET)
    output = probes(image, signing.Oracle(image))
    for filename, (names, rows) in output.items():
        raw = signing.table(names, rows)
        file = HERE / filename
        if sys.argv[1:] == ["--write"]:
            file.write_text(raw)
        require(file.read_text() == raw, filename)
        print(filename, len(rows), hashlib.sha256(raw.encode()).hexdigest())


if __name__ == "__main__":
    main()
