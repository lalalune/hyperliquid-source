"""Compare both 7-byte copies, all external references and the original FDE."""
import sys
import struct
from pathlib import Path
sys.path.insert(0, "research/work-items/RE-011-i3922-using-big-blocks")
from verify import readers, require, digest, direct, DECODER, ROLE, unwind
from key import measure
import byte_progress
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

A = DECODER
START = 0x298d52a - A


def compare(folder):
    files = Path(folder) / "objects"
    model, = [m for m in readers.Objects(files).functions() if m["role"] == ROLE]
    body = bytes.fromhex(model["body"])
    image = readers.Image()
    code = image.read(A, image.fdes[A] - A, ".text")
    print(readers.SHA, hex(A), hex(image.fdes[A]), digest(code))
    print("calls", *map(hex, direct(image, 0x1f2ab10, A, 2)))
    print("source", len(body), digest(body))
    fields = model["fields"]
    require(len(fields) == 39 and len(body) == len(code) == 1719, "different codegen context")
    stats = byte_progress.compare(body, code, fields)
    print("raw outside equal-outside", *(stats[k] for k in ("raw_equal_bytes", "non_relocation_bytes", "equal_non_relocation_bytes")))
    print("unmasked differences", [hex(A+i) for i in stats["non_relocation_difference_offsets"]])
    require(stats["non_relocation_difference_offsets"] == [START+i for i in (9, 11, 13, 15)], "residual")
    cs = Cs(CS_ARCH_X86, CS_MODE_64)
    def stores(buf, compiled):
        seq = list(cs.disasm(buf, A))
        require(len(seq) == 404 and sum(x.size for x in seq) == len(buf), "instruction extent")
        # Exact loads and stores guarantee that the shared byte is source[3] both times.
        loads = ["eax, dword ptr [rsp + 0x20]", "ecx, dword ptr [rsp + 0x23]"]
        writes = ["dword ptr [rsp + 0x38], eax", "dword ptr [rsp + 0x3b], ecx"]
        group = [i for i in seq if A+START <= i.address < A+START+16]
        if not all(i.mnemonic == "mov" and i.size == 4 for i in group):
            return False
        ops = [i.op_str for i in group]
        return ops[:2] == loads and ops[2:] == (writes if compiled else writes[::-1])
    require(stores(body, True) and stores(code, False), "store order")
    for original, compiled in ((body, True), (code, False)):
        print("copy", original[START:START+16].hex())
        wrong = bytearray(original)
        wrong[START+11] ^= 1
        require(not stores(bytes(wrong), compiled), "changed overlap")
    frames = []
    candidates = {}
    helpers = {0x29e3b10, 0x29eca70, 0x2e32040}
    sizes = {image.fdes[a]-a: a for a in helpers}
    target = unwind.load_target()
    for p in sorted(files.glob("*.o")):
        data = p.read_bytes()
        if "deps_alloy_serde" not in p.name:
            continue
        obj = unwind.Object(data)
        for names, s, pos, n in obj.functions():
            if n in sizes:
                a = sizes[n]
                raw, rel = obj.body(s, pos, n)
                if all(raw[j] == target.body(a,n)[j] for j in range(n)
                       if not any(k <= j < k+w for k,w in rel)):
                    row, _, _ = measure((obj,names,s,pos,n),a,image,target)
                    candidates.setdefault(a,[]).append(row)
            if n != len(body):
                continue
            raw, rel = obj.body(s, pos, n)
            if raw == body:
                require(rel == tuple((f["offset"],4) for f in fields), "mask")
                frames.append(obj.frame(s, pos))
    have, = frames
    require(candidates.keys() == helpers, "helper set")
    for a, rows in sorted(candidates.items()):
        for row in rows:
            print("candidate", hex(a), row["bytes"], row["raw_equal_bytes"],
                  row["source_body_sha256"], row["symbol"], [r["offset"] for r in row["relocations"]])
    want = target.frame(A)
    require(not unwind.differences(have, want) and have["sites"] == want["sites"]
            and have["filters"] == want["filters"], "frame differences")
    print("frame", hex(want["fde"]), hex(want["lsda_va"]), want["sites"])
    readers.EARLIER.clear()
    for f in fields:
        off = f["offset"]
        require(f["kind"] in (2,4,9) and f["addend"] == -4, "relocation")
        ref = A+off+4+struct.unpack_from("<i",code,off)[0]
        dest = image.relative[ref] if f["kind"] == 9 else ref
        if "table" in f:
            offsets = struct.unpack(f"<{len(f['table'])}i", image.read(dest, len(f["table"])*4, ".rodata"))
            require([dest+x-A for x in offsets] == f["table"], "jump table")
        elif "words" in f:
            entries = readers.words(f["words"], dest, image)
            require(entries and len(entries) == 1, "vtable")
            print("formatter", hex(entries[0][1]))
        elif "location" in f:
            require(readers.located(f["location"], dest, image), "location")
        else:
            require("role" in f and (dest in image.fdes or f["role"] == "_Unwind_Resume"), "callee")
        print(hex(A+off), f["kind"], hex(ref), hex(dest), f.get("role",f))
    print("unmatched, no registration")


if __name__ == "__main__":
    compare(sys.argv[1])
