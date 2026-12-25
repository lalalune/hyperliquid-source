"""Retain contrary compiler records and exercise the exact comparison on corrupt inputs."""
from collections import Counter

from archives import retrieve
from frames import bind, parse_table, route
from placement import unique_path
from scope import require
import unwind_compare_115 as elf

PRIOR = {
    0x16914d0: "RE-009-i3910-props-link/objects/functions/rocks00:46",
    0x1691e20: "RE-009-i3910-props-link/objects/functions/rocks00:43",
    0x16957a0: "RE-009-i3910-props-link/objects/functions/probe09:58",
    0x3d57b50: "RE-009-i3910-slot-release/census/records/1",
    0x16e5e90: "RE-009-i3910-drop-twins/compiler/bodies/buffer",
}


def exact(frame, reference):
    require(not elf.differences(frame, reference) and frame["sites"] == reference["sites"] and
            frame["filters"] == reference["filters"], "different unwind record")


def reject(counts, key, function, *args):
    try:
        function(*args)
    except ValueError:
        counts[key] += 1
        return
    raise ValueError("accepted control " + key)


def corruption(raw, i):
    return raw[:i] + bytes([raw[i] ^ 1]) + raw[i + 1:]


def equal_bytes(candidate, reference):
    require(candidate == reference, "different placed bytes")


def flip_all(expected, observed, counts, key):
    equal_bytes(expected, observed)
    for i in range(len(expected)):
        reject(counts, key, equal_bytes, corruption(expected, i), observed)


def alternative(row, target, code, counts, who):
    bind(row, code, Counter())
    # Some previous packets omit the section position. They are negative
    # witnesses here. No terminal position is needed to reject a mismatch.
    table = parse_table(bytes.fromhex(row["section"]))
    frame = elf.record(0, row["size"], bytes.fromhex(row["cfa"]), bytes.fromhex(row["cie"]),
                       row["personality"], table)
    reason = elf.cause(frame, target)
    require(reason in ("padding", "call-site-ranges") and row.get("result", reason) == reason,
            "misclassified alternative")
    reject(counts, who + "_" + reason, exact, frame, target)
    if reason == "padding":
        delta = len(frame["cfa"]) - len(target["cfa"])
        require(abs(delta) == 4, "unexpected padding difference")
        return reason, str(delta), "-"
    before, after = frame["sites"], target["sites"]
    require(before[1] == (129, 5, 169, 0) and after[1] == (107, 27, 169, 0)
            and before[2:] == after[2:], "cleanup range control")
    return reason, "0", "0x81..0x86 vs 0x6b..0x86"


def check_alternatives(image, rejected, counts):
    rows = []
    for (key, name, result), row in rejected.items():
        va = int(key, 16)
        values = alternative(row, image.frame(va), image.body(va, row["size"]), counts, "compiler")
        rows.append((key, name, *values))
    for va, path in PRIOR.items():
        row = retrieve(path)
        values = alternative(row, image.frame(va), image.body(va, row["size"]), counts, "earlier")
        rows.append((hex(va), path, *values))
    return rows


def corrupt(image, bodies, frames, placed, header, counts):
    """Use both structural corruption and exact byte tests, including placement fields."""
    sec = image.secs[".eh_frame_hdr"]
    original = image.data[sec["offset"]:sec["offset"] + sec["size"]]
    flip_all(header[:12], original[:12], counts, "header_prefix_byte")
    seen = set()
    for va, row in bodies.items():
        ref = image.frame(va)
        item, frame = placed[va], frames[va]
        code = image.body(va, frame["range"])
        off = 12 + 8 * item["index"]
        flip_all(header[off:off + 8], original[off:off + 8], counts, "header_entry_byte")
        flip_all(item["encoded"], image._record_bytes(item["fde"]), counts, "fde_byte")
        if item["cie"] not in seen:
            cie = image._record_bytes(item["cie"])
            flip_all(item["common"], cie, counts, "cie_byte")
            seen.add(item["cie"])
        reject(counts, "wrong_range", exact, dict(frame, range=frame["range"] - 1), ref)
        reject(counts, "wrong_cie", exact, dict(frame, cie=corruption(frame["cie"], 9)), ref)
        reject(counts, "wrong_personality", exact, dict(frame, personality="other"), ref)
        reject(counts, "wrong_cfa", exact, dict(frame, cfa=corruption(frame["cfa"], len(frame["cfa"]) - 1)), ref)
        reject(counts, "truncated_fde", equal_bytes, item["encoded"][:-1], image._record_bytes(item["fde"]))
        # An actual raw fixed text byte must fail the unplaced binding.
        if "body" in row:
            data = bytes.fromhex(row["body"])
            reject(counts, "wrong_text", bind, dict(row, body=corruption(data, 0).hex()), code, Counter())
        if frame["lsda"] is None:
            continue
        table = frame["lsda"]
        flip_all(table, ref["lsda"], counts, "lsda_byte")
        reject(counts, "truncated_lsda", parse_table, table[:-1])
        reject(counts, "nonzero_table_suffix", parse_table, table + b"\1")
        bad = list(frame["sites"])
        lo, n, pad, action = bad[0]
        bad[0] = (lo, 0, pad, action)
        reject(counts, "empty_interval", route, code, dict(frame, sites=bad), Counter())
        bad[0] = (lo, n, len(code), action)
        reject(counts, "outside_pad", route, code, dict(frame, sites=bad), Counter())
        if frame["filters"]:
            reject(counts, "wrong_exception_spec", parse_table, table[:-1] + b"\1")
        if frame["types"]:
            # The catch-all type pointer is null. Action 5 links *back* to a
            # cleanup, via a signed displacement relative to the link field.
            require(frame["types"] == (None,) and table[-9:-7] == b"\x01\x7d", "mixed action form")
            reject(counts, "nonnull_catch_type", parse_table, corruption(table, len(table) - 5))
            reject(counts, "broken_signed_link", parse_table, table[:-8] + b"\x7f" + table[-7:])
    witness = next(r["lsda"] for r in frames.values() if r["lsda"])
    reject(counts, "duplicate_table", unique_path, [witness], [witness, witness])
    reject(counts, "missing_table", unique_path, [witness], [])
