"""Apply compiler RELA fields after assigning symbols to disjoint witnesses."""
from bisect import bisect_left
from collections import Counter
import json
import struct

from bindings import packet, mask, contract, dispatch, same
from image import HERE, JOIN, TASK, i32, one, require, sha

# Match compiler relocation kind and symbol fragment. Anonymous labels refer
# to the fixed compiler section. No subject-destination columns enter this map.
SYMBOLS = {
    2: {".rodata._ZN5tokio": "switch", "anon.19": "notified", "anon.20": "state120",
        "anon.38": "ref_count", "anon.39": "state633", "Lanon.60": "unexpected",
        "Lanon.61": "core373", "Lanon.22": "block29", "Lanon.10": "twice",
        "Lanon.12": "task32", "_ZN3std3sys12thread": "destroy",
        "destroyNtNtNt": "kv_destroy", "anon.aa3d05524c0a0223c7a34c7eb217bec1.14": "coop"},
    4: {"cancel_task": "cancel", "core..Cell$": "cell", "BlockReader5point": "point",
        "core..Stage$": "stage", "8complete": "complete", "reader..BlockReader$": "reader",
        "result..Result$": "result", "closure$u7d$$u7d$..Guard$": "guard",
        "_Unwind_Resume": "resume", "4poll4Poll": "poll_drop"},
    9: {"_rjem_sdallocx": "sdalloc", "5panic": "panic", "9panic_fmt": "fmt",
        "8register": "register", "memcpy": "memcpy", "9drop_slow": "arc",
        "13expect_failed": "expect", "16panic_in_cleanup": "cleanup", "TaskIdGuard": "task_id",
        "___rust_panic_cleanup": "catch", "GLOBAL_PANIC_COUNT": "global_count",
        "5defer": "defer", "RestoreOnPending": "restore"},
    22: {"7CONTEXT": "context"}, 23: {"LOCAL_PANIC_COUNT": "local"},
}


def compiler_inputs():
    prior = packet("point-task")
    row, = json.loads((prior/"census.json").read_bytes())["records"]
    fdes = [line.split()[-1] for line in (prior/"offline.log").read_text().splitlines()
            if line.startswith("object FDE ")]
    require(len(fdes) == 2 and fdes[0][16:] == fdes[1][16:], "two prior task frames")
    obj = dict(body=(prior/"bodies.bin").read_bytes().hex(), fde=fdes[0], lsda=row["lsda_hex"],
               fields=[[e["offset"], e["symbol"], e["kind"], e["addend"]]
                       for e in row["relocations"]], dispatch=row["switch"]["addends"])
    require(sha(bytes.fromhex(obj["body"])) == row["source_body_sha256"] and
            obj["fde"][42:] == row["cfi_hex"], "point compiler input")
    join = json.loads((HERE/"join-object.json").read_text())
    return {TASK: obj, JOIN: join}


def relax(buf, off):
    rex, op, modrm = buf[off-3:off]
    require(rex in (0x48, 0x4c) and op in (0x8b, 0x03) and modrm & 0xc7 == 5,
            "not a register-preserving IE load")
    reg = modrm >> 3 & 7
    if op == 0x8b:
        buf[off-3:off] = bytes([0x48 if rex == 0x48 else 0x49, 0xc7, 0xc0 | reg])
    else:
        require(reg != 4, "LEA would need a SIB byte")
        buf[off-3:off] = bytes([0x48 if rex == 0x48 else 0x4d, 0x8d, 0x80 | reg << 3 | reg])


def relocate(start, raw, fields):
    buf = bytearray(raw)
    for field in fields:
        off, kind, add = (field[k] for k in ("offset", "kind", "addend"))
        ref = field["reference"]
        require(buf[off:off+4] == bytes(4), "overlapping or nonzero compiler field")
        if kind == 22:
            relax(buf, off)
            value = ref
        elif kind == 23:
            value = ref + add
        else:
            value = ref + add - start - off
        struct.pack_into("<i", buf, off, value)
    return bytes(buf)


def assign(v, obj, where):
    fields = []
    for off, name, kind, add in obj["fields"]:
        role = one(key for part, key in SYMBOLS[kind].items() if part in name)
        require(add in ((0, 8) if kind == 23 else (-4,)), "unexpected ELF addend")
        d = dict(offset=off, kind=kind, addend=add, symbol=name, role=role, reference=where[role])
        if kind == 9 and role != "memcpy":
            d["got_target"] = v.relative[v.got(where[role])]
        if kind == 22:
            d["relaxation"] = "gottpoff-ie-le"
        if kind == 23:
            d["tls_offset"] = where[role]
        fields.append(d)
    return fields


def unwind(v, addr, obj, cie_template):
    """Index plus adjacent CIE and typed table boundaries, without either subject FDE."""
    fde = bytearray.fromhex(obj["fde"])
    data = bytes.fromhex(obj["lsda"])
    f = v.fdes[addr]
    ordered = sorted(v.fdes.values())
    i = bisect_left(ordered, f)
    prev, nxt = ordered[i-1], ordered[i+1]
    cie = same(prev+4-v.word(prev+4), nxt+4-v.word(nxt+4))
    require(f+len(fde) == nxt and prev+v.word(prev)+4 == f and
            len(fde) == i32(fde)+4 and i32(fde, 12) == len(bytes.fromhex(obj["body"])) and
            fde[16] == 4 and i32(fde, 8) == i32(fde, 17) == 0, "FDE section shape")
    # CIE is shared with unrelated records. Cross-check the rust_eh_personality
    # binding against the independent RE-009-abci-begin-join study.
    slot = one(k for k, value in v.relative.items() if value == 0x5cad7b0)
    checked = bytearray(cie_template)
    require(i32(checked, 19) == 0 and v.length[0x5cad7b0] == 1439, "personality")
    struct.pack_into("<i", checked, 19, slot-cie-19)
    require(checked == v.read(cie, len(checked)), "CIE template and pointer")
    before = prev+17+v.word(prev+17)
    after = nxt+17+v.word(nxt+17)
    # uleb128 table and site lengths both fit one byte in these two predecessors.
    h = v.read(before, 5)
    require(h[:2] == b"\xff\x9b" and h[2] < 128 and h[3] == 1 and h[4] < 128 and
            v.read(before+5+h[4], 2) == b"\x7f\x00", "previous negative exception filter")
    end_types = before+3+h[2]
    require(v.read(end_types, 1) == b"\0", "empty negative type list")
    lsda = (end_types + 1 + 3) & ~3
    require(before < lsda <= after-len(data), "adjacent exception tables")
    struct.pack_into("<ii", fde, 4, f+4-cie, addr-f-8)
    struct.pack_into("<i", fde, 17, lsda-f-17)
    return [(addr, ".eh_frame", f, bytes(fde)),
            (addr, ".gcc_except_table", lsda, data)], dict(
                cie=cie, personality_slot=slot, previous_fde=prev, next_fde=nxt,
                previous_lsda=before, next_lsda=after)


def predict(v, inputs):
    refs, witnesses = contract(v)
    base, table, targets = dispatch(v, inputs[TASK]["dispatch"])
    refs["switch"] = base
    # Confirm add-to-LEA relaxation on a separate task instance.
    alternative = v.insn(0x2b1d460, 0x51e)
    require(alternative.mnemonic == "lea" and alternative.operands[1].mem.disp == refs["context"]
            and alternative.operands[0].reg == alternative.operands[1].mem.base, "TLS add witness")
    witnesses["dispatch_targets"] = targets
    data = [(TASK, ".rodata", base, table)]
    code = {}
    cie = bytes.fromhex(inputs[JOIN]["cie"])
    for a, obj in inputs.items():
        raw = bytes.fromhex(obj["body"])
        fields = assign(v, obj, refs)
        n = Counter(d["kind"] for d in fields)
        expect = {2: 16, 4: 12, 9: 35, 22: 7, 23: 4} if a == TASK else {2: 3, 4: 3, 9: 6, 22: 1}
        require(n == expect and len(mask(obj["fields"])) == len(fields)*4+n[22]*3,
                "field census")
        code[a] = relocate(a, raw, fields), fields
        more, witnesses[hex(a)] = unwind(v, a, obj, cie)
        data.extend(more)
    return code, data, witnesses
