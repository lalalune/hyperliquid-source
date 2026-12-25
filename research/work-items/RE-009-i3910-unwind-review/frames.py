"""Decode unplaced compiler exports. None of these constructors takes a target frame."""
from bisect import bisect_left
import capstone

from scope import require, sha
from byte_progress import compare
import unwind_compare_115 as elf


def parse_table(raw):
    if not raw:
        return None

    def null_entry(off, value):
        require(value == 0, "unexpected type entry")
        return None

    result = elf.parse_lsda(raw, 0, len(raw), null_entry)
    table = result["raw"]
    require(raw.startswith(table) and len(raw) - len(table) <= 3 and not any(raw[len(table):]),
            "nonzero or excessive table suffix")
    # Only these three forms occur here. An empty exception specification
    # includes the terminal ULEB zero at the type-table base.
    chains = result["filters"]
    if chains:
        delta, p = elf.uleb(raw, 2, len(raw))
        require(raw[1] == 0x9b and p + delta + 1 == len(table) and table[-1] == 0,
                "negative filter requires empty terminated spec")
        if chains == {1: (-1,)}:
            require(result["types"] == (), "negative-only type table")
        else:
            require(chains == {1: (-1,), 5: (1, 0), 7: (1,)} and result["types"] == (None,),
                    "unexpected action chain")
    else:
        require(result["types"] == () and raw[1] == 0xff, "type-free table")
    return result


def compile_frame(row):
    cie, cfa = (bytes.fromhex(row[key]) for key in ("cie", "cfa"))
    exc = parse_table(bytes.fromhex(row["section"]))
    if exc:
        require(row["personality"] == "rust_eh_personality" and cie[9:14] == b"zPLR\0"
                and cfa[:5] == b"\x04" + bytes(4), "exception augmentation")
    else:
        require(row["personality"] is None and cie[9:12] == b"zR\0" and cfa[:1] == b"\0",
                "plain augmentation")
    require(0 < row["size"] < 2**31 and len(cfa) % 4 == 0, "FDE shape")
    if len(cfa) - elf.program_end(cfa) >= 4:
        require(row.get("last") is True, "long CFA padding outside final compiler FDE")
    return elf.record(0, row["size"], cfa, cie, row["personality"], exc)


def offsets(row):
    return row["offsets"] if "offsets" in row else [p for p, _, _ in row["fields"]]


def bind(row, code, counts):
    """Raw compiler objects where available. Never substitute target bytes for an object."""
    require(len(code) == row["size"], "code length")
    places = offsets(row)
    end = 0
    for p in places:
        require(type(p) is int and end <= p and p + 4 <= len(code), "invalid field interval")
        end = p + 4
    counts["text_fields"] += len(places)
    require(len(places) * 4 < len(code), "no fixed bytes")
    require("body" in row, "missing compiler text")
    body = bytes.fromhex(row["body"])
    require(len(body) == len(code) and all(body[p:p + 4] == bytes(4) for p in places), "unplaced compiler text")
    if "offsets" in row:
        require(elf.same_code(body, [(p, 4) for p in places], code), "fixed text mismatch")
        same = sum(x == y for x, y in zip(body, code))
        counts["object_records"] += 1
        counts["object_text"] += len(code)
        counts["object_raw_equal"] += same
        counts["object_fixed"] += len(code) - 4 * len(places)
        counts["width_only_records"] += 1
        return "widths", sha(body), same
    fields = []
    for pos, kind, addend in row["fields"]:
        require(kind in (2, 4, 9, 22, 23) and body[pos:pos + 4] == bytes(4), "compiler field")
        fields.append(dict(offset=pos, kind=kind, addend=addend))
        if kind == 22:
            fields[-1]["relaxation"] = "gottpoff-ie-le"
            counts["tls_ie_le"] += 1
        elif kind == 23:
            counts["tpoff32"] += 1
    stats = compare(body, code, fields)
    require(stats["relocation_qualified"], "compiler text mismatch")
    counts["object_records"] += 1
    counts["object_text"] += len(code)
    counts["object_raw_equal"] += stats["raw_equal_bytes"]
    counts["object_fixed"] += stats["equal_non_relocation_bytes"]
    return "raw", sha(body), stats["raw_equal_bytes"]


def cfi(data, starts, counts):
    """Accept the observed x86-64 DW_CFA forms, tracking PC and CFA rules."""
    pc, r, disp = 0, 7, 8
    p, last = 1 + data[0], elf.program_end(data)
    require(len(data) - last < 8, "excess compiler nops")
    counts["extended_terminal_frames"] += len(data) - last >= 4
    advances = []
    while p < len(data):
        op, p = data[p], p + 1
        if op:
            counts["cfi_ops"] += 1
        else:
            counts["cfi_nops"] += 1
            continue
        if op in (2, 3) or 0x40 <= op <= 0x7f:
            if op >= 0x40:
                step = op & 63
            else:
                width = op - 1
                step = int.from_bytes(data[p:p + width], "little")
                p += width
            pc += step
            require(step and pc in starts, "invalid CFA advance")
            advances.append(pc)
        elif op >= 0xc0:  # DW_CFA_restore
            require(op & 63 <= 16, "restore register")
        elif op >= 0x80:  # DW_CFA_offset, data alignment -8
            offset, p = elf.uleb(data, p, len(data))
            require(op & 63 <= 16 and offset > 0, "saved register")
        elif op in (0x0c, 0x0d, 0x0e, 0x2e):
            if op in (0x0c, 0x0d):
                r, p = elf.uleb(data, p, len(data))
            if op in (0x0c, 0x0e):
                disp, p = elf.uleb(data, p, len(data))
            if op == 0x2e:  # DW_CFA_GNU_args_size
                _, p = elf.uleb(data, p, len(data))
            require(r in (6, 7) and disp >= 8, "unsupported CFA rule")
        else:
            raise ValueError(f"unsupported DW_CFA {op:#x}")
    require(p == len(data), "CFA overrun")
    counts["cfi_advances"] += len(advances)
    return len(advances)


def route(code, frame, counts):
    """Check instruction boundaries for the CFI transitions and every call-site record."""
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoded = list(md.disasm_lite(code, 0))
    require(sum(r[1] for r in decoded) == len(code), "incomplete instruction decode")
    starts = {r[0] for r in decoded}
    calls = [r[0] for r in decoded if r[2] == "call"]
    advances = cfi(frame["cfa"], starts | {len(code)}, counts)
    end, sites = 0, []
    pads = set()
    for lo, n, pad, action in frame["sites"] or ():
        require(n and end <= lo and lo in starts and (lo + n == len(code) or lo + n in starts),
                "invalid protected interval")
        require((not pad or pad in starts) and (not action or pad), "invalid landing pad")
        end = lo + n
        chain = frame["filters"][action] if action else ()
        covered = bisect_left(calls, end) - bisect_left(calls, lo)
        sites.append((lo, end, pad, action, ",".join(map(str, chain)) or "-", covered))
        counts["covered_calls"] += covered
        counts["pad_references"] += bool(pad)
        counts["actions"] += bool(action)
        counts["sites"] += 1
        if pad:
            pads.add(pad)
    counts["landing_pads"] += len(pads)
    counts["instructions"] += len(decoded)
    return advances, sites
