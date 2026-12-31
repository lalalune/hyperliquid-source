"""RE-004 #3913. Rebuild the DayParent pretty JSON writer 0x5499f70 and bind its 24 relocation fields.

Reads the pinned node #115 ELF only; never executes it. Pure Python stdlib + repo tools.
python3 census.py          compare fresh objects in work/agy-fees-day-parent with census.json and bodies.bin
python3 census.py --write  regenerate census.json and bodies.bin from fresh objects
python3 census.py --replay replay census.json and bodies.bin against the ELF (no build needed)
"""
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path[:0] = [str(ROOT / "tools"), str(HERE.parent / "RE-004-node115-stake-discount-json-pretty")]
import fees_credit_distribution_115 as target
import verify as pretty
from byte_progress import compare, require

VA, SIZE = 0x5499f70, 1207
CALLS = {
    "serialize_entry_rates": 0x5078020,
    "serialize_entry_opt_day": 0x50793a0,
    "serialize_entry_f64": 0x509f0d0,
    "serialize_key": 0x510d230,
    "Frac_serialize": 0x5495080,
    "do_reserve_and_handle": 0x5963a10,
}
GOT = {
    "memcpy": "memcpy",
    "panicking5panic": 0x1680e60,
    "panic_const_add_overflow": 0x1681da0,
    "panic_const_sub_overflow": 0x1681e40,
    "Error6syntax": 0x5c54800,
}
KEYS = {0x928f85: b"r", 0x928f88: b"b", 0x929552: b"t", 0x929557: b"s"}
DAY_RATES_VA, DAY_RATES_SIZE = 0x5497eb0, 821
PLT32, GOTPCREL, PC32 = 4, 9, 2
RELATIVE, GLOB_DAT = 8, 6


def objects(run):
    return sorted((ROOT / "work/agy-fees-day-parent" / run / "out").glob("daily.daily.*.rcgu.o"))


def frames_of(objs, symbol):
    found = []
    for obj in objs:
        secs, data, names, syms = pretty.parse(obj.read_bytes())
        idx = [i for i, s in enumerate(syms) if s[0] == symbol and s[1] == 2]
        if not idx:
            continue
        _, _, sec, value, _ = syms[idx[0]]
        eh = data[names[".eh_frame"]]
        for off, info, add in struct.iter_unpack("<QQq", data[names[".rela.eh_frame"]]):
            if syms[info >> 32][2] == sec and add == value:
                length, ptr = struct.unpack_from("<II", eh, off - 8)
                cie = off - 4 - ptr
                found.append((eh[off - 8:off - 4 + length], eh[cie:cie + 24]))
    return found


def extract_function_with_section_data(objs, needle):
    """Use pretty.functions (resolving cross-CGU symbols) plus STT_SECTION 1-byte key literals."""
    found = pretty.functions(objs, needle)
    for fn in found:
        # Fill any STT_SECTION PC32 relocation whose data was empty in pretty.functions
        need = [r for r in fn["relocations"] if r["kind"] == PC32 and not r.get("data")]
        if need:
            for obj in objs:
                secs, data, names, syms = pretty.parse(obj.read_bytes())
                for name, kind, sec_idx, value, size in syms:
                    if kind == 2 and name == fn["symbol"] and size == len(fn["body"]):
                        rela_idx = names.get(".rela" + secs[sec_idx]["name"])
                        if rela_idx is None:
                            continue
                        by_off = {}
                        for roff, rinfo, radd in struct.iter_unpack("<QQq", data[rela_idx]):
                            off = roff - value
                            sn, sk, ss, sv, ssz = syms[rinfo >> 32]
                            if (rinfo & 0xffffffff) == PC32 and sk == 3 and 0 < ss < len(secs):
                                by_off[off] = (secs[ss]["name"], data[ss], radd)
                        for r in need:
                            if r["offset"] in by_off:
                                sec_s, blob, radd = by_off[r["offset"]]
                                r["section"] = sec_s
                                r["data"] = blob
                                r["addend"] = radd
    return found


def call_label(symbol, va_hint=None):
    if "serialize_key" in symbol:
        return "serialize_key"
    if "do_reserve_and_handle" in symbol:
        return "do_reserve_and_handle"
    if "Frac" in symbol and "serialize" in symbol:
        return "Frac_serialize"
    if "serialize_entry" in symbol:
        if va_hint == 0x5078020:
            return "serialize_entry_rates"
        if va_hint == 0x50793a0:
            return "serialize_entry_opt_day"
        if va_hint == 0x509f0d0:
            return "serialize_entry_f64"
    raise ValueError("unrecognized call symbol: " + symbol)


def fields_of(relocs, dst):
    rows = []
    for r in relocs:
        row = dict(offset=r["offset"], width=4, kind=r["kind"], addend=r["addend"])
        if r["kind"] == PLT32:
            va = VA + r["offset"] + struct.unpack_from("<i", dst, r["offset"])[0] - r["addend"]
            row["label"] = call_label(r["symbol"], va)
        elif r["kind"] == GOTPCREL:
            row["label"] = pretty.one_label(GOT, r["symbol"])
        else:
            require(r["kind"] == PC32 and len(r["data"]) > 0, "unexpected relocation " + r["symbol"][-50:])
            if r["section"].startswith(".data.rel.ro") and len(r["data"]) == 24:
                row["label"] = "location"
                row["line_col_hex"] = r["data"][16:24].hex()
            elif len(r["data"]) == 1:
                row["label"] = "key"
                row["data_hex"] = r["data"].hex()
            else:
                row["label"] = "data"
                row["data_hex"] = r["data"].hex()
        rows.append(row)
    return rows


def validate(tools, body, dst, fields):
    read, got, dyn, dynname = tools
    result = compare(body, dst, [dict(offset=f["offset"], width=4, kind=f["kind"], addend=f["addend"],
                                      label=f["label"]) for f in fields])
    require(result["relocation_qualified"], "non-relocation difference")
    bound = []
    for f in fields:
        va = VA + f["offset"] + struct.unpack_from("<i", dst, f["offset"])[0] - f["addend"]
        row = dict(f)
        if f["kind"] == PLT32:
            require(va == CALLS[f["label"]], "call destination " + f["label"])
        elif f["kind"] == GOTPCREL:
            require(got["address"] <= va < got["address"] + got["size"], "GOT slot outside .got")
            kind, sym, addend = dyn[va]
            want = GOT[f["label"]]
            if isinstance(want, str):
                require(kind == GLOB_DAT and dynname(sym) == want, "GOT symbol " + f["label"])
            else:
                require(kind == RELATIVE and addend == want, "GOT target " + f["label"])
                row["got_target"] = addend
        elif f["label"] == "location":
            here = read(va, 24)
            require(here[16:24].hex() == f["line_col_hex"], "panic Location line/column")
            kind, _s, path = dyn[va]
            require(kind == RELATIVE, "Location path pointer")
            length = struct.unpack_from("<Q", here, 8)[0]
            require(read(path, length).endswith(pretty.SER_RS), "Location file is not serde_json/src/ser.rs")
        elif f["label"] == "key":
            require(KEYS.get(va) == bytes.fromhex(f["data_hex"]) == read(va, 1), "key constant")
        else:
            want = bytes.fromhex(f["data_hex"])
            require(read(va, len(want)) == want, "data constant")
        row["target_va"] = va
        bound.append(row)
    return result, bound


def main():
    image = (ROOT / target.BINARY).read_bytes()
    print("node #115", target.check_digest(image))
    img = target.Image(image)
    fs = target.Fdes(img)
    tools = pretty.image_tools(image)
    frame = fs.range_of(VA)
    require(frame["start"] == VA and frame["end"] == VA + SIZE, "FDE extent")
    dst = img.read(VA, SIZE)

    objs_a = objects("a")
    objs_b = objects("b")
    objs_neg = objects("neg")
    a, = extract_function_with_section_data(objs_a, "DayParent")
    b, = extract_function_with_section_data(objs_b, "DayParent")
    neg, = extract_function_with_section_data(objs_neg, "DayParent")
    require(a["body"] == b["body"] and a["relocations"] == b["relocations"], "independent builds differ")
    require(len(neg["body"]) != SIZE, "negative control matched extent unexpectedly")
    print("two independent builds agree:", len(a["body"]), "B; negative control (tuple-of-values zero_arr):", len(neg["body"]), "B")

    # Control: DayRates 0x5497eb0 from the same build still equals saved RE-004-node115-fees-day-rates/bodies.bin
    dr_a, = extract_function_with_section_data(objs_a, "DayRates")
    saved_dr = (HERE.parent / "RE-004-node115-fees-day-rates/bodies.bin").read_bytes()
    require(len(dr_a["body"]) == DAY_RATES_SIZE and dr_a["body"] == saved_dr, "DayRates control changed")
    print("DayRates control: 821/821 B identical to RE-004-node115-fees-day-rates/bodies.bin")

    body = a["body"]
    fields = fields_of(a["relocations"], dst)
    result, bound = validate(tools, body, dst, fields)
    print(hex(VA), "DayParent:", result["raw_equal_bytes"], "raw bytes equal,", len(bound), "fields bound")

    rejected = 0
    for i in range(SIZE):
        changed = bytearray(dst)
        changed[i] ^= 1
        try:
            validate(tools, body, bytes(changed), fields)
        except (ValueError, KeyError):
            rejected += 1
            continue
        raise ValueError("undetected change at +" + str(i))
    require(rejected == SIZE, "bit-flip control count")
    print(rejected, "single-bit mutations rejected")

    (obj_fde, cie), = frames_of(objs_a, a["symbol"])
    linked_len = struct.unpack_from("<I", img.read(frame["fde"], 4), 0)[0]
    linked = img.read(frame["fde"], 4 + linked_len)
    require(obj_fde[8:12] == bytes(4) and obj_fde[12:].rstrip(b"\x00") == linked[12:].rstrip(b"\x00"), "FDE program")
    require(cie == img.read(frame["fde"] + 4 - int.from_bytes(linked[4:8], "little"), 24), "CIE")
    print("FDE program and CIE equal (CIE pointer and initial location excluded)")

    rec = dict(
        start=VA, end=VA + SIZE, frame=frame, symbol=a["symbol"], compiled=len(body),
        source_offset=0, source_body_sha256=pretty.sha(body), target_body_sha256=pretty.sha(dst),
        result=result, relocations=bound, mutations_rejected=rejected,
        negative_control_bytes=len(neg["body"]), object_fde=obj_fde.hex(), target_fde=linked.hex(),
        cie=cie.hex(),
    )
    doc = dict(target_sha256=target.SHA256, source_sha256=pretty.sha((HERE / "daily.rs").read_bytes()), record=rec)
    for name, data in [("census.json", (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode()), ("bodies.bin", body)]:
        if sys.argv[1:] == ["--write"]:
            (HERE / name).write_bytes(data)
        require((HERE / name).read_bytes() == data, name + " differs from fresh build")
    print("census.json and bodies.bin reproduce")


def replay():
    image = (ROOT / target.BINARY).read_bytes()
    print("node #115", target.check_digest(image))
    img = target.Image(image)
    fs = target.Fdes(img)
    tools = pretty.image_tools(image)
    doc = json.loads((HERE / "census.json").read_text())
    rec = doc["record"]
    body = (HERE / "bodies.bin").read_bytes()
    require(doc["source_sha256"] == pretty.sha((HERE / "daily.rs").read_bytes()), "daily.rs digest")
    require(pretty.sha(body) == rec["source_body_sha256"] and len(body) == SIZE, "bodies.bin")
    frame = fs.range_of(VA)
    require(frame == rec["frame"] and frame["start"] == VA and frame["end"] == VA + SIZE, "FDE extent")
    dst = img.read(VA, SIZE)
    require(pretty.sha(dst) == rec["target_body_sha256"], "target body")
    keep = ("offset", "width", "kind", "addend", "label", "line_col_hex", "data_hex")
    fields = [dict((k, f[k]) for k in keep if k in f) for f in rec["relocations"]]
    result, bound = validate(tools, body, dst, fields)
    require(bound == rec["relocations"] and result == rec["result"], "bound fields differ from census.json")
    for i in range(SIZE):
        changed = bytearray(dst)
        changed[i] ^= 1
        try:
            validate(tools, body, bytes(changed), fields)
        except (ValueError, KeyError):
            continue
        raise ValueError("undetected change at +" + str(i))
    linked = img.read(frame["fde"], len(bytes.fromhex(rec["target_fde"])))
    require(linked.hex() == rec["target_fde"], "target FDE")
    print(hex(VA), "DayParent replay:", result["raw_equal_bytes"], "raw bytes equal,", len(bound),
          "fields bound,", SIZE, "low-bit changes rejected")


if __name__ == "__main__":
    if sys.argv[1:] == ["--replay"]:
        replay()
    else:
        main()
