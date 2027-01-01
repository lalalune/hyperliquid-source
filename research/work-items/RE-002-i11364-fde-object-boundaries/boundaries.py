#!/usr/bin/env python3
"""RE-002 #11364 / #11362: map all 457 end-of-object-padded .eh_frame FDEs of node #115.

Both LLVM 22.1.2 (rustc 1.95.0) and GCC/GNU as 13.3.0 pad every FDE to 4 bytes and round the
final FDE of each input object to 8 bytes with 4 extra DW_CFA_nop bytes when needed. LLD keeps
those padding bytes in .eh_frame. Each of the 457 marked FDEs therefore identifies the final
FDE of an input object (a lower bound on input objects with FDEs, since objects whose last FDE
already ends on an 8-byte boundary carry no mark).

  boundaries.py                    verify committed tables & run negative controls (no compiler)
  boundaries.py --write            regenerate boundaries.tsv, spans.tsv, summary.json
  boundaries.py --check-compilers  also re-verify LLVM sysroot and GCC/G++ 13.3.0 padding rules

The captured node #115 binary is parsed statically, never executed.
"""
import argparse
from collections import Counter
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as unwind  # noqa: E402

BULK = ROOT / "research/work-items/RE-002-node115-unwind-comparison"
SPEC = importlib.util.spec_from_file_location("unwind_bulk_compare", BULK / "compare.py")
compare = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(compare)

CATALOGUE_PATH = ROOT / "research/catalogue/byte-coverage.json"
BOUNDARY_COLS = (
    "index", "start", "end", "fde_va", "cie", "cfa_len", "unpadded_len", "program_end",
    "trailing_nops", "lsda", "next_start", "text_gap", "eh_next_start",
    "span_start", "span_fdes", "span_code_bytes", "span_cie0", "span_cie1", "span_cie2",
    "owner", "next_owner", "owner_changes", "span_dominant_owner",
)
BINARY_BOUNDARY_COLS = BOUNDARY_COLS[:19]
SPAN_COLS = (
    "index", "span_start", "span_end", "end_fde_start", "end_fde_cie", "fdes",
    "code_bytes", "cie0", "cie1", "cie2", "lsda_count", "homogeneous_owner",
    "dominant_owner", "dominant_count", "top_owners",
)
BINARY_SPAN_COLS = SPAN_COLS[:11]


def load_catalogue_owners():
    raw = CATALOGUE_PATH.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    rows = json.loads(raw)["windows"]
    owners = {}
    for w in rows:
        owners.setdefault(w["start"], w.get("dependency") or w["component"])
    return sha, owners


def derive(target, owners):
    fdes_by_text = sorted(target.fdes.values(), key=lambda f: f["start"])
    cie_order = sorted(target.cies.keys())
    cie_idx = {va: i for i, va in enumerate(cie_order)}

    # .eh_frame order within each CIE
    eh_next_by_start = {}
    cie_stats = {}
    for c_i, c_va in enumerate(cie_order):
        c_fdes = sorted([f for f in target.fdes.values() if f["cie"] == c_va], key=lambda f: f["fde"])
        ooo = sum(1 for a, b in zip(c_fdes, c_fdes[1:]) if a["start"] > b["start"])
        c_padded = []
        for idx, f in enumerate(c_fdes):
            eh_next_by_start[f["start"]] = c_fdes[idx + 1]["start"] if idx + 1 < len(c_fdes) else None
            fr = target.frame(f["start"])
            if unwind.trimmed(fr["cfa"]) != fr["cfa"]:
                c_padded.append(f)
        pad_ooo = sum(1 for a, b in zip(c_padded, c_padded[1:]) if a["start"] > b["start"])
        cie_stats[str(c_i)] = {
            "cie_va": f"{c_va:#x}",
            "total_fdes": len(c_fdes),
            "padded_fdes": len(c_padded),
            "eh_order_vs_text_out_of_order": ooo,
            "padded_eh_order_vs_text_out_of_order": pad_ooo,
        }

    padded_indices = []
    for i, f in enumerate(fdes_by_text):
        fr = target.frame(f["start"])
        if unwind.trimmed(fr["cfa"]) != fr["cfa"]:
            padded_indices.append(i)

    # Every padded FDE terminates a .text span; the final FDE of #115 is itself padded.
    unwind.require(bool(padded_indices) and padded_indices[-1] == len(fdes_by_text) - 1,
                   "final .text FDE must terminate the last span")

    boundary_rows = []
    span_rows = []
    prev = 0
    trailing_hist = Counter()
    owner_hist = Counter()
    owner_transitions = 0
    homogeneous_spans = 0
    single_fde_spans = 0

    for rank, end_idx in enumerate(padded_indices, start=1):
        span_fdes = fdes_by_text[prev:end_idx + 1]
        prev = end_idx + 1
        f = span_fdes[-1]
        fr = target.frame(f["start"])
        tail = fr["cfa"]
        pe = unwind.program_end(tail)
        trailing = len(tail) - pe
        unwind.require(4 <= trailing <= 7, f"{f['start']:#x}: unexpected trailing DW_CFA_nop count {trailing}")
        trailing_hist[str(trailing)] += 1

        span_cie = Counter(cie_idx[x["cie"]] for x in span_fdes)
        span_code = sum(x["end"] - x["start"] for x in span_fdes)
        span_lsdas = sum(1 for x in span_fdes if x["lsda"] is not None)
        span_owners = Counter(owners.get(x["start"], "uncompared") for x in span_fdes)
        dom_owner, dom_count = span_owners.most_common(1)[0]
        homog = 1 if len(span_owners) == 1 else 0
        homogeneous_spans += homog
        if len(span_fdes) == 1:
            single_fde_spans += 1

        owner = owners.get(f["start"], "uncompared")
        owner_hist[owner] += 1
        nxt = fdes_by_text[end_idx + 1] if end_idx + 1 < len(fdes_by_text) else None
        nxt_owner = owners.get(nxt["start"], "uncompared") if nxt else "-"
        changed = 1 if (nxt is not None and owner != nxt_owner) else 0
        owner_transitions += changed
        gap = (nxt["start"] - f["end"]) if nxt else 0
        eh_nxt = eh_next_by_start[f["start"]]

        boundary_rows.append({
            "index": str(rank),
            "start": f"{f['start']:x}",
            "end": f"{f['end']:x}",
            "fde_va": f"{f['fde']:x}",
            "cie": str(cie_idx[f["cie"]]),
            "cfa_len": str(len(tail)),
            "unpadded_len": str(len(tail) - 4),
            "program_end": str(pe),
            "trailing_nops": str(trailing),
            "lsda": f"{f['lsda']:x}" if f["lsda"] is not None else "-",
            "next_start": f"{nxt['start']:x}" if nxt else "-",
            "text_gap": str(gap),
            "eh_next_start": f"{eh_nxt:x}" if eh_nxt is not None else "-",
            "span_start": f"{span_fdes[0]['start']:x}",
            "span_fdes": str(len(span_fdes)),
            "span_code_bytes": str(span_code),
            "span_cie0": str(span_cie[0]),
            "span_cie1": str(span_cie[1]),
            "span_cie2": str(span_cie[2]),
            "owner": owner,
            "next_owner": nxt_owner,
            "owner_changes": str(changed),
            "span_dominant_owner": f"{dom_owner}:{dom_count}/{len(span_fdes)}",
        })

        top3 = ",".join(f"{k}:{v}" for k, v in span_owners.most_common(3))
        span_rows.append({
            "index": str(rank),
            "span_start": f"{span_fdes[0]['start']:x}",
            "span_end": f"{span_fdes[-1]['end']:x}",
            "end_fde_start": f"{f['start']:x}",
            "end_fde_cie": str(cie_idx[f["cie"]]),
            "fdes": str(len(span_fdes)),
            "code_bytes": str(span_code),
            "cie0": str(span_cie[0]),
            "cie1": str(span_cie[1]),
            "cie2": str(span_cie[2]),
            "lsda_count": str(span_lsdas),
            "homogeneous_owner": str(homog),
            "dominant_owner": dom_owner,
            "dominant_count": str(dom_count),
            "top_owners": top3,
        })

    unwind.require(sum(int(r["fdes"]) for r in span_rows) == len(fdes_by_text), "span FDE partition sum")
    hdr = compare.header(target)
    unwind.require(hdr["equal"] and hdr["fdes_padded_as_last_of_an_object"] == len(boundary_rows),
                   "header/padding agreement")

    summary = {
        "target_sha256": unwind.SHA256,
        "eh_frame_hdr": hdr,
        "total_fdes": len(fdes_by_text),
        "padded_fdes": len(boundary_rows),
        "spans": len(span_rows),
        "single_fde_spans": single_fde_spans,
        "trailing_nops_histogram": dict(sorted(trailing_hist.items())),
        "by_cie": cie_stats,
        "catalogue_annotations": {
            "owner_histogram": dict(sorted(owner_hist.items(), key=lambda kv: (-kv[1], kv[0]))),
            "owner_transitions": owner_transitions,
            "homogeneous_owner_spans": homogeneous_spans,
        },
    }
    return boundary_rows, span_rows, summary


def check_compiler_rules():
    """Verify LLVM 22.1.2 (rustc 1.95.0 sysroot) and GCC/G++ 13.3.0 end-of-object padding rules."""
    llvm = compare.padding_rule()
    unwind.require(llvm["padded_last"] > 0 and llvm["padded_elsewhere"] == 0, "LLVM padding rule violated")

    gcc_ver = subprocess.run(["gcc", "--version"], capture_output=True, text=True, check=True).stdout.splitlines()[0]
    rustc_ver = subprocess.run(["rustc", "+1.95.0", "--version"], capture_output=True, text=True, check=True).stdout.strip()
    tot_obj = tot_fde = pad_last = pad_other = 0
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        for n in range(1, 9):
            cfile = td / f"c_{n}.c"
            cfile.write_text("\n".join(
                f"int f{i}(int x) {{ volatile int a = x + {i}; return a * (x + 1); }}" for i in range(n)
            ) + "\n")
            ofile = td / f"c_{n}.o"
            subprocess.run(["gcc", "-O2", "-fPIC", "-c", str(cfile), "-o", str(ofile)], check=True)
            obj = unwind.Object(ofile.read_bytes())
            places = list(obj.frame_places())
            padded = [unwind.trimmed(obj.frame(*pl)["cfa"]) != obj.frame(*pl)["cfa"] for pl in places]
            tot_obj += 1
            tot_fde += len(places)
            pad_last += sum(padded[-1:])
            pad_other += sum(padded[:-1])
        for n in range(1, 9):
            cppfile = td / f"cpp_{n}.cpp"
            lines = ["#include <stdexcept>", "#include <string>"]
            for i in range(n):
                lines.append(
                    f"int g{i}(const std::string& s) {{ try {{ if ((int)s.size() < {i}) "
                    f"throw std::runtime_error(\"e\"); return (int)s.size() + {i}; }} "
                    f"catch (const std::exception&) {{ return -1; }} }}"
                )
            cppfile.write_text("\n".join(lines) + "\n")
            ofile = td / f"cpp_{n}.o"
            subprocess.run(["g++", "-O2", "-fPIC", "-c", str(cppfile), "-o", str(ofile)], check=True)
            obj = unwind.Object(ofile.read_bytes())
            places = list(obj.frame_places())
            padded = [unwind.trimmed(obj.frame(*pl)["cfa"]) != obj.frame(*pl)["cfa"] for pl in places]
            tot_obj += 1
            tot_fde += len(places)
            pad_last += sum(padded[-1:])
            pad_other += sum(padded[:-1])
    gcc = {"objects": tot_obj, "fdes": tot_fde, "padded_last": pad_last, "padded_elsewhere": pad_other}
    unwind.require(gcc["padded_last"] > 0 and gcc["padded_elsewhere"] == 0, "GCC padding rule violated")
    return {"rustc": rustc_ver, "llvm_sysroot": llvm, "gcc": gcc_ver, "gcc_synthetic_c_cpp": gcc}


def format_tsv(cols, rows):
    lines = ["\t".join(cols)]
    for r in rows:
        lines.append("\t".join(r[c] for c in cols))
    return "\n".join(lines) + "\n"


def parse_tsv(text, cols):
    lines = text.splitlines()
    unwind.require(bool(lines) and tuple(lines[0].split("\t")) == cols, "TSV header mismatch")
    out = []
    for line in lines[1:]:
        parts = line.split("\t")
        unwind.require(len(parts) == len(cols), "TSV column count mismatch")
        out.append(dict(zip(cols, parts)))
    return out


def verify_tables(target, boundary_rows, span_rows, summary, catalogue_sha=None, owners=None):
    """Verify binary-grounded invariants strictly; verify catalogue annotations when catalogue_sha matches."""
    if owners is None:
        catalogue_sha, owners = load_catalogue_owners()
    want_b, want_s, want_sum = derive(target, owners)

    unwind.require(len(boundary_rows) == len(want_b), "boundary row count mismatch")
    unwind.require(len(span_rows) == len(want_s), "span row count mismatch")
    for got, want in zip(boundary_rows, want_b):
        for c in BINARY_BOUNDARY_COLS:
            unwind.require(got[c] == want[c], f"boundary {want['start']} field {c} mismatch")
    for got, want in zip(span_rows, want_s):
        for c in BINARY_SPAN_COLS:
            unwind.require(got[c] == want[c], f"span {want['index']} field {c} mismatch")
    for key in ("target_sha256", "eh_frame_hdr", "total_fdes", "padded_fdes", "spans",
                "single_fde_spans", "trailing_nops_histogram", "by_cie"):
        unwind.require(summary.get(key) == want_sum[key], f"summary field {key} mismatch")

    exact_catalogue = (summary.get("catalogue_sha256") == catalogue_sha)
    if exact_catalogue:
        unwind.require(boundary_rows == want_b, "boundary catalogue annotations differ")
        unwind.require(span_rows == want_s, "span catalogue annotations differ")
        unwind.require(summary.get("catalogue_annotations") == want_sum["catalogue_annotations"],
                       "summary catalogue annotations differ")
    return exact_catalogue, want_sum


def run_controls(target, boundary_rows, span_rows, summary, catalogue_sha, owners):
    cases = []

    # 1. Drop one boundary row
    bad_b = list(boundary_rows[:-1])
    cases.append(("drop one boundary row", bad_b, span_rows, summary))

    # 2. Alter trailing_nops on first boundary
    bad_b = [dict(r) for r in boundary_rows]
    bad_b[0]["trailing_nops"] = "3"
    cases.append(("alter trailing_nops to 3", bad_b, span_rows, summary))

    # 3. Replace a padded FDE start with an unpadded FDE start
    unpadded_va = next(f["start"] for f in target.fdes.values()
                       if unwind.trimmed(target.frame(f["start"])["cfa"]) == target.frame(f["start"])["cfa"])
    bad_b = [dict(r) for r in boundary_rows]
    bad_b[0]["start"] = f"{unpadded_va:x}"
    cases.append(("substitute unpadded FDE as boundary", bad_b, span_rows, summary))

    # 4. Corrupt span FDE count
    bad_s = [dict(r) for r in span_rows]
    bad_s[0]["fdes"] = str(int(bad_s[0]["fdes"]) + 1)
    cases.append(("corrupt span FDE count", boundary_rows, bad_s, summary))

    # 5. Alter padded_fdes count in summary
    bad_sum = dict(summary, padded_fdes=summary["padded_fdes"] - 1)
    cases.append(("alter summary padded_fdes", boundary_rows, span_rows, bad_sum))

    # 6. Alter .eh_frame_hdr sha256 in summary
    bad_hdr = dict(summary["eh_frame_hdr"], sha256="0" * 64)
    bad_sum = dict(summary, eh_frame_hdr=bad_hdr)
    cases.append(("alter .eh_frame_hdr sha256", boundary_rows, span_rows, bad_sum))

    out = []
    for name, b, s, sm in cases:
        try:
            verify_tables(target, b, s, sm, catalogue_sha, owners)
            out.append((name, "ACCEPTED"))
        except Exception:
            out.append((name, "rejected"))
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--check-compilers", action="store_true")
    args = ap.parse_args()

    target = unwind.load_target()
    catalogue_sha, owners = load_catalogue_owners()

    if args.write:
        b_rows, s_rows, summary = derive(target, owners)
        summary["catalogue_sha256"] = catalogue_sha
        if args.check_compilers:
            comp = check_compiler_rules()
            (HERE / "compiler_rule.json").write_text(json.dumps(comp, indent=1, sort_keys=True) + "\n")
            summary["compiler_rule_verified"] = True
        (HERE / "boundaries.tsv").write_text(format_tsv(BOUNDARY_COLS, b_rows))
        (HERE / "spans.tsv").write_text(format_tsv(SPAN_COLS, s_rows))
        (HERE / "summary.json").write_text(json.dumps(summary, indent=1, sort_keys=True) + "\n")
        print(f"Wrote {len(b_rows)} boundaries and {len(s_rows)} spans (catalogue {catalogue_sha[:12]})")

    b_rows = parse_tsv((HERE / "boundaries.tsv").read_text(), BOUNDARY_COLS)
    s_rows = parse_tsv((HERE / "spans.tsv").read_text(), SPAN_COLS)
    summary = json.loads((HERE / "summary.json").read_text())
    exact, _ = verify_tables(target, b_rows, s_rows, summary, catalogue_sha, owners)
    print(f"Verified {len(b_rows)} padded FDEs and {len(s_rows)} .text spans against #115 "
          f"(catalogue exact={exact})")

    if args.check_compilers and not args.write:
        comp = check_compiler_rules()
        saved = json.loads((HERE / "compiler_rule.json").read_text())
        unwind.require(comp["llvm_sysroot"] == saved["llvm_sysroot"], "LLVM sysroot rule drift")
        unwind.require(comp["gcc_synthetic_c_cpp"] == saved["gcc_synthetic_c_cpp"], "GCC padding rule drift")
        print("Verified LLVM sysroot and GCC/G++ 13.3.0 padding rules:", json.dumps(comp, sort_keys=True))

    ctrl = run_controls(target, b_rows, s_rows, summary, catalogue_sha, owners)
    for name, outcome in ctrl:
        print(f"control: {name}: {outcome}")
    unwind.require(all(o == "rejected" for _, o in ctrl), "a negative control was accepted")


if __name__ == "__main__":
    main()
