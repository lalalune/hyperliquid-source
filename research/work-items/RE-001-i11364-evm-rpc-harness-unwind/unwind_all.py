"""MIT. Compare node 115 unwind metadata (FDE, CIE, LSDA) of functions placed by evm-rpc harness packets.

Usage: python3 unwind_all.py [--write] [--build-root DIR]
  For each packet in CAPTURES it runs the packet build.sh into DIR/PACKET (a new temporary
  directory when --build-root is absent; an existing DIR/PACKET is reused) and compares every
  function of the packet records.json with the target, using the comparison of
  RE-001-i11364-evm-rpc-batch4-unwind/unwind.py. Never executes ELFs.
"""
import argparse, io, json, os, runpy, subprocess, sys, tempfile
from pathlib import Path
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.dont_write_bytecode = True
U = runpy.run_path(str(HERE.parent / "RE-001-i11364-evm-rpc-batch4-unwind/unwind.py"), run_name="unwind")
CAPTURES = [("RE-011-i3922-evm-rpc-server-macro", "target/release/deps/evm_rpc_api-*.rcgu.o"),
            ("RE-011-i3922-evm-rpc-register-error-debug", "target/release/deps/evm_rpc_rmd-*.rcgu.o"),
            ("RE-011-i3922-evm-rpc-log-bloom-filters", "target/release/deps/evm_rpc_api-*.rcgu.o"),
            ("RE-011-i3922-evm-rpc-json-from-str", "target/release/deps/evm_rpc_json-*.rcgu.o"),
            ("RE-011-i3922-evm-rpc-method-map-insert", "target/release/deps/evm_rpc_mi-*.rcgu.o"),
            ("RE-011-i3922-evm-rpc-tokio-timeouts", "target/release/deps/evm_rpc_tk-*.rcgu.o"),
            ("RE-011-i3922-evm-rpc-url-query-drop", "target/release/deps/evm_rpc_url-*.rcgu.o"),
            ("RE-011-i3922-evm-rpc-tcp-connect-drop", "target/release/deps/evm_rpc_tc-*.rcgu.o"),
            ("RE-011-i3922-evm-rpc-fxhash-str", "target/release/deps/evm_rpc_rh-*.rcgu.o")]


def objects(build, pattern):
    """Map every defined function symbol of the post-LTO objects to (elf, frames, symtab)."""
    out = dict()
    for path in sorted(build.glob(pattern)):
        data = path.read_bytes()
        if data[:4] != b"\x7fELF":
            continue
        elf = ELFFile(io.BytesIO(data))
        if elf.get_section_by_name(".eh_frame") is None:
            continue
        frames = U["object_frames"](elf)
        symtab = elf.get_section_by_name(".symtab")
        for s in symtab.iter_symbols():
            if s["st_info"]["type"] == "STT_FUNC" and s["st_shndx"] in frames:
                out.setdefault(s.name, []).append((elf, frames, symtab))
    return out


def padding_check(node, row, elf, frames, symtab):
    """Equal after masks once the length field is ignored and trailing DW_CFA_nop bytes are dropped."""
    s = [x for x in symtab.iter_symbols() if x.name == row["symbol"]][0]
    of = frames[s["st_shndx"]][1]
    tf = node.record(int(row["fde_va"], 16))
    masks = [m for m in row["fde"]["masks"]]
    a, b = bytearray(tf), bytearray(of)
    for o, n in masks + [[0, 4]]:
        a[o:o + n] = bytes(n)
        b[o:o + n] = bytes(n)
    return dict(target_length=len(tf), rebuilt_length=len(of),
                equal=bytes(a).rstrip(bytes(1)) == bytes(b).rstrip(bytes(1)))


def run(root, write):
    decode = runpy.run_path(str(U["DECODER"]))["decode"]
    node = U["Node"]()
    result, lines = dict(), []
    for packet, pattern in CAPTURES:
        src = ROOT / "research/work-items" / packet
        build = root / packet
        if not build.exists():
            subprocess.run(["sh", str(src / "build.sh"), str(build)], cwd=ROOT, check=True,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        by = objects(build, pattern)
        objs = json.loads((src / "objects.json").read_text())
        recs = json.loads((src / "records.json").read_text())["records"]
        rows, missing = [], 0
        for r in recs:
            name = next(o["name"] for o in objs if o["code"] and o["offset"] == r["source_offset"])
            hits = by.get(name, [])
            if len(hits) != 1:
                missing += 1
                continue
            elf, frames, symtab = hits[0]
            row = U["compare_one"](node, elf, frames, symtab, name, r["start"], r["end"], decode)
            row["fde_padding"] = None if row["fde"]["normalized_equal"] else padding_check(node, row, elf, frames, symtab)
            rows.append(row)
        result[packet] = rows
        lsdas = [x["lsda"] for x in rows if x["lsda"]]
        lines.append("%s records %d compared %d without one object symbol %d" % (packet, len(recs), len(rows), missing))
        lines.append("  FDE equal after masks %d CIE equal after masks %d" % (
            sum(x["fde"]["normalized_equal"] for x in rows), sum(x["cie"]["normalized_equal"] for x in rows)))
        lines.append("  LSDAs %d raw equal %d bytes %d with relocations %d" % (
            len(lsdas), sum(x["raw_equal"] for x in lsdas), sum(x["size"] for x in lsdas),
            sum(1 for x in lsdas if x["relocations"])))
        for x in rows:
            bad = [k for k in ("fde", "cie") if not x[k]["normalized_equal"]]
            if x["fde_padding"] and x["fde_padding"]["equal"]:
                bad = ["fde length %d vs rebuilt %d, equal once trailing DW_CFA_nop padding is dropped" % (x["fde_padding"]["target_length"], x["fde_padding"]["rebuilt_length"])] + bad[1:]
            if x["lsda"] and not x["lsda"]["raw_equal"]:
                bad.append("lsda")
            if bad:
                lines.append("  differs %s %s" % (x["start"], bad))
    print("\n".join(lines))
    out = HERE / "measurements.json"
    text = json.dumps(dict(target_sha256=U["SHA"], packets=result), indent=1, sort_keys=True) + "\n"
    if write:
        out.write_text(text)
    U["require"](out.read_text() == text, "measurements.json is not reproduced")
    print("measurements.json reproduced")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--build-root")
    args = ap.parse_args()
    if args.build_root:
        run(Path(args.build_root), args.write)
        return
    with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as tmp:
        run(Path(tmp), args.write)


if __name__ == "__main__":
    main()
