"""Static comparison of node #115 spot update, conversion and release."""
import io
import json
import runpy
import struct
import sys
from hashlib import sha256
from pathlib import Path

import capstone
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("assertions required")
HERE = Path(__file__).resolve().parent
record = runpy.run_path("research/work-items/RE-004-spot-record-115/verify.py")
u, d, objects, compare = (record[k] for k in ("u", "d", "objlib", "compare"))
MAP, DROP, SCALE = 0x46decb0, 0x46e9fc0, 0x3c4b1a0
COPY, FREE, FACTOR = 0x64df508, 0x64df4a0, 0x64e4ed8
REPORT, LOCATION, RESUME = 0x64e4ea8, 0x6487460, 0x63f0a50
POW, TOKEN, UNWRAP = 0x6476a48, 0x64768d8, 0x64df830
DEST = {
    MAP: [COPY]*3 + [FACTOR]*2 + [FREE]*4 + [COPY]*2 +
         [LOCATION, REPORT]*4 + [DROP]*3 + [RESUME],
    DROP: [FREE, FREE],
    SCALE: [POW, UNWRAP, TOKEN, UNWRAP],
}
NAMES = {COPY: "memcpy", FACTOR: "checked_sz_to_wei", FREE: "_rjem_sdallocx",
         REPORT: "overflow_event", RESUME: "_Unwind_Resume", UNWRAP: "option13unwrap_failed"}
cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
cs.detail = True


def context(f):
    record["product"]["context"](f)
    record["context"](f)
    rel = f.image.relative()
    if not (rel[UNWRAP] == 0x1680c10 and rel[FACTOR] == SCALE):
        raise AssertionError()
    for a, line, col in [(POW, 1206, 57), (TOKEN, 119, 33)]:
        if not (f.read(rel[a], 19) == b"l1/src/spot_meta.rs"):
            raise AssertionError()
        if not (struct.unpack("<QII", f.read(a+8, 16)) == (19, line, col)):
            raise AssertionError()
    elf = ELFFile(io.BytesIO(f.image.blob))
    plt = elf.get_section_by_name(".rela.plt")
    stub = f.read(RESUME, 6)
    if not (stub[:2] == b"\xff\x25" and RESUME+6+struct.unpack_from("<i", stub, 2)[0] == 0x64ee178):
        raise AssertionError()
    entry, = [r for r in plt.iter_relocations() if r["r_offset"] == 0x64ee178]
    if not (entry["r_info_type"] == 7 and entry["r_addend"] == 0):
        raise AssertionError()
    if not (elf.get_section(plt["sh_link"]).get_symbol(entry["r_info_sym"]).name == "_Unwind_Resume"):
        raise AssertionError()
    caller = 0x3d19aa0
    code = {a: (m, op) for a, _, m, op in cs.disasm_lite(f.read(caller, 1477), caller)}
    for a, op in [(0x3d19abe, "movzx r13d, byte ptr [rdx + 0x284]"),
                  (0x3d19ac6, "mov byte ptr [rsp + 0xf], r13b"),
                  (0x3d19d76, "xor r13b, 1"), (0x3d19d7a, "mov byte ptr [rsp + 0xe], r13b"),
                  (0x3d19d88, "lea rcx, [rsp + 0xf]"), (0x3d19d97, "lea rax, [rsp + 0xe]"),
                  (0x3d19de5, "lea rdx, [rsp + 0x68]")]:
        if not (" ".join(code[a]) == op):
            raise AssertionError()


def extract(folder):
    rows = {}
    for path in sorted(folder.glob("libmap.*.o")):
        obj = objects.Object(path.read_bytes())
        for sym, body, _, cie, cfi, lsda in u.object_frames(obj, {95, 212, 1200}):
            if "drop_in_place" in sym and "base..Rec$GT$" in sym:
                a = DROP
            else:
                a = {"convert": MAP, "checked_sz_to_wei": SCALE}[sym]
            if not (a not in rows):
                raise AssertionError()
            fields = []
            for dest, (p, k, name, idx, off, add) in zip(
                    DEST[a], objects.relocations(obj, ".text."+sym), strict=True):
                if not (add == -4 and body[p:p+4] == bytes(4)):
                    raise AssertionError()
                field = dict(offset=p, width=4, symbol=name, kind=k, addend=add)
                if dest in (POW, TOKEN, LOCATION):
                    if not (k == 2 and off == 0):
                        raise AssertionError()
                    section = obj.sections[idx]["name"]
                    _, size, line, column = struct.unpack("<QQII", obj.data[section])
                    (pos, kind, _, i, start, plus), = objects.relocations(obj, section)
                    if not ((pos, kind) == (0, 1)):
                        raise AssertionError()
                    src = obj.data[obj.sections[i]["name"]][start+plus:start+plus+size].decode()
                    if not (Path(src).resolve() == HERE / ("map.rs" if dest == LOCATION else "base.rs")):
                        raise AssertionError()
                    token = {POW: "factor()", TOKEN: "tokens.get", LOCATION: "overflow_event(0)"}[dest]
                    if not (token in Path(src).read_text().splitlines()[line-1]):
                        raise AssertionError()
                    field["source_location"] = [src, line, column]
                elif dest == DROP:
                    if not (k == 4 and off == 0):
                        raise AssertionError()
                else:
                    if not (k == (4 if dest == RESUME else 9) and name.endswith(NAMES[dest])):
                        raise AssertionError()
                fields.append(field)
            rows[a] = dict(symbol=sym, body=body.hex(), cie=cie.hex(), cfi=cfi.hex(),
                           lsda=lsda and lsda.hex(), relocations=fields, destinations=DEST[a])
    if not (all(r["symbol"] == ".text."+rows[DROP]["symbol"] for r in rows[MAP]["relocations"][-4:-1])):
        raise AssertionError()
    return rows


def placed(row, a):
    out = bytearray.fromhex(row["body"])
    for dest, r in zip(row["destinations"], row["relocations"], strict=True):
        p = r["offset"]
        struct.pack_into("<i", out, p, dest-a-p+r["addend"])
    return out


def decode(body):
    code = list(cs.disasm(body, MAP))
    if not (sum(i.size for i in code) == len(body)):
        raise AssertionError()
    index = {i.address: n for n, i in enumerate(code)}
    lines, refs = [], []
    for n, i in enumerate(code):
        text = i.mnemonic + " " + i.op_str
        if i.group(capstone.CS_GRP_JUMP):
            text = f"{i.mnemonic} #{index[i.operands[0].imm]}"
        for op in i.operands:
            if op.type == capstone.CS_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP:
                dest = i.address+i.size+op.mem.disp
                text = text.split("[rip")[0] + f"[{dest:#x}]"
                refs.append((n, i.address-MAP+i.disp_offset, dest))
            if i.mnemonic == "call" and op.type == capstone.CS_OP_IMM:
                refs.append((n, i.address-MAP+i.imm_offset, op.imm))
        lines.append((i.address-MAP, text))
    return lines, refs


def unwind_indices(lines, length, cfi, lsda):
    from elftools.common.construct_utils import ULEB128
    from elftools.common.utils import struct_parse

    offsets = {off: i for i, (off, _) in enumerate(lines)}
    offsets[length] = len(lines)
    if not (lsda[:4] == bytes.fromhex("ffff0134") and len(lsda) == 56):
        raise AssertionError()
    data = io.BytesIO(lsda[4:])
    sites = []
    while data.tell() < 52:
        start, size, pad, action = [struct_parse(ULEB128("x"), data) for _ in range(4)]
        if not (action == 0 and size > 0):
            raise AssertionError()
        sites.append([offsets[start], offsets[start+size], offsets[pad] if pad else None])
    if not (len(sites) == 9 and data.tell() == 52):
        raise AssertionError()
    # The six pushes and stack allocation finish at PC +17. The
    # DW_CFA_advance_loc2 operand takes us past the deallocation.
    if not (cfi[:35] == bytes.fromhex("410e10420e18420e20420e28420e30410e38470ed00783078c068d058e048f03860203")):
        raise AssertionError()
    if not (cfi[37:].rstrip(b"\x00") == bytes.fromhex("0e38410e30420e28420e20420e18420e10410e08410ed007")):
        raise AssertionError()
    end = offsets[17+struct.unpack_from("<H", cfi, 35)[0]]
    if not (lines[end-1][1] == "add rsp, 0x398" and lines[end][1] == "pop rbx"):
        raise AssertionError()
    return dict(sites=sites, after_stack_restore=end)


def report(folder):
    f = u.Frames(d.read_target(d.NODE.read_bytes()))
    context(f)
    rows = extract(folder/"first")
    if not (rows == extract(folder/"second")):
        raise AssertionError()
    for a in (SCALE, DROP, MAP):
        r = rows[a]
        native = f.get(a)
        body = bytes.fromhex(r["body"])
        target = f.read(a, native["size"])
        r.update(start=a, end=a+len(target), fde=native["fde"], target_sha256=sha256(target).hexdigest(),
                 source_sha256=sha256(body).hexdigest(), target_cfi=native["code"].hex())
        if not (native["cie"] == bytes.fromhex(r["cie"])):
            raise AssertionError()
        resolved = placed(r, a)
        if a != MAP:
            if not (len(body) == len(target) and native["lsda"] is r["lsda"] is None):
                raise AssertionError()
            r["cfi_padding"] = u.compare(native, f.read, bytes.fromhex(r["cie"]), bytes.fromhex(r["cfi"]), None)
            r["comparison"] = compare(body, target, r["relocations"])
            if not (r["comparison"]["relocation_qualified"] and resolved == target != placed(r, a+1)):
                raise AssertionError()
            for i in range(len(target)):
                bad = bytearray(target)
                bad[i] ^= 1
                if not (bad != resolved):
                    raise AssertionError()
            print(hex(a), "raw", r["comparison"]["raw_equal_bytes"], "placed", len(target),
                  "mutations rejected", len(target), "CFI padding", r["cfi_padding"])
            continue
        if not ((len(body), len(target)) == (1200, 1201)):
            raise AssertionError()
        r["target_lsda_va"] = native["lsda"]
        r["target_lsda"] = f.read(native["lsda"], 56).hex()
        if not (r["target_lsda"] != r["lsda"] and r["target_cfi"] != r["cfi"]):
            raise AssertionError()
        source, srefs = decode(resolved)
        original, trefs = decode(target)
        if not ([off for _, off, _ in srefs] == [q["offset"] for q in r["relocations"]]):
            raise AssertionError()
        if not ([(i, dest) for i, _, dest in trefs] == [(i, dest) for i, _, dest in srefs]):
            raise AssertionError()
        for _, off, _ in trefs:
            bad = bytearray(target)
            bad[off] ^= 1
            if not (decode(bad)[1] != trefs):
                raise AssertionError()
        unwind = unwind_indices(source, len(body), bytes.fromhex(r["cfi"]), bytes.fromhex(r["lsda"]))
        if not (unwind == unwind_indices(original, len(target), native["code"], bytes.fromhex(r["target_lsda"]))):
            raise AssertionError()
        pads = [pad for _, _, pad in unwind["sites"] if pad is not None]
        if not (len(pads) == 6 and len(set(pads)) == 2):
            raise AssertionError()
        # Swap just the first protected range's landing pad for the other
        # real pad. Both destinations remain valid instruction boundaries.
        changed = bytearray.fromhex(r["lsda"])
        if not (changed[12:14] == bytes.fromhex("fa08")):
            raise AssertionError()
        changed[12:14] = bytes.fromhex("eb08")
        if not (unwind_indices(source, len(body), bytes.fromhex(r["cfi"]), changed) != unwind):
            raise AssertionError()
        print("unwind by instruction index", unwind, "swapped cleanup rejected")
        r["unwind_by_instruction"] = unwind
        r["target_reference_fields"] = trefs
        diff = [[i, src, dst] for i, (src, dst) in enumerate(zip(source, original, strict=True)) if src[1] != dst[1]]
        if not (len(source) == 267 and [v[0] for v in diff] == [
            32, 33, 34, 35, 46, 49, 52, 54, 55, 84, 87, 98, 123, 124, 125, 128,
            130, 174, 175, 176, 177, 184, 187, 189, 201, 226, 228, 240, 242]):
            raise AssertionError()
        if not (diff[8][1][1] == "jmp #88" and diff[8][2][1] == "jmp #87"):
            raise AssertionError()
        r["instruction_differences"] = diff
        print(hex(a), "extent mismatch 1200 vs 1201, no credit", len(source), "instructions",
              len(diff), "differences", len(srefs), "reference mutations rejected")
        print("differing instruction indices", [v[0] for v in diff])
    return dict(target_sha256=d.SHA, records=[rows[a] for a in (MAP, SCALE, DROP)])


if __name__ == "__main__":
    print("RE-004 #115", d.SHA)
    content = (json.dumps(report(Path(sys.argv[1])), indent=2)+"\n").encode()
    if sys.argv[2:] == ["--write"]:
        (HERE/"records.json").write_bytes(content)
    if not (content == (HERE/"records.json").read_bytes()):
        raise AssertionError()
    print("records.json", sha256(content).hexdigest())
