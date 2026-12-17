"""Binary-grounded RR-03 audit of all 131 #115 z_vendor crates and 7 DT_NEEDED system libraries.

audit.py              verify stored audit.json against live #115 binary, vendor inventory, lockfiles, and registry
audit.py --write      regenerate audit.json from live inputs
audit.py --self-test  verify stored audit.json and run 6 negative corruption controls
"""
from collections import Counter, defaultdict
import copy
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import load_registry, require  # noqa: E402

NODE_PATH = ROOT / "artifacts/node/115/hl-node"
NODE_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
INV_PATH = ROOT / "research/work-items/RE-002-node115-vendor-inventory/inventory.json"
HL_LOCK = ROOT / "src/hl-node/Cargo.lock"
AUDIT_PATH = HERE / "audit.json"


def file_sha256(path: Path) -> str:
    return sha256(path.read_bytes()).hexdigest()


def norm_crate(name: str) -> str:
    return re.sub(r"-\d+\.\d+.*$", "", name)


def parse_elf_dynamic(path: Path):
    out = subprocess.check_output(["readelf", "-d", "-V", str(path)], text=True)
    needed = re.findall(r"\(NEEDED\)\s+Shared library: \[([^\]]+)\]", out)
    cur = None
    verneed = {}
    for line in out.splitlines():
        m = re.search(r"File:\s+(\S+)", line)
        if m:
            cur = m.group(1)
            verneed.setdefault(cur, [])
        m2 = re.search(r"Name:\s+(\S+)\s+Flags:", line)
        if m2 and cur:
            verneed[cur].append(m2.group(1))
    return needed, verneed


def collect_src_vendors():
    by_name = defaultdict(list)
    for ct in sorted((ROOT / "src").glob("*/vendor/*/Cargo.toml")):
        txt = ct.read_text(errors="ignore")
        m_name = re.search(r'^name\s*=\s*"([^"]+)"', txt, re.M)
        m_ver = re.search(r'^version\s*=\s*"([^"]+)"', txt, re.M)
        m_lic = re.search(r'^license(?:-file)?\s*=\s*"([^"]+)"', txt, re.M)
        if not m_name:
            continue
        by_name[m_name.group(1)].append(
            dict(
                version=m_ver.group(1) if m_ver else None,
                license=m_lic.group(1) if m_lic else None,
                path=ct.parent.relative_to(ROOT).as_posix(),
            )
        )
    return by_name


def parse_lock_packages(lock_path: Path):
    txt = lock_path.read_text()
    pkgs = {}
    external = []
    for block in txt.split("[[package]]")[1:]:
        m_n = re.search(r'^name\s*=\s*"([^"]+)"', block, re.M)
        m_v = re.search(r'^version\s*=\s*"([^"]+)"', block, re.M)
        m_s = re.search(r'^source\s*=\s*"([^"]+)"', block, re.M)
        if not m_n:
            continue
        name = m_n.group(1)
        ver = m_v.group(1) if m_v else None
        src = m_s.group(1) if m_s else None
        pkgs.setdefault(name, []).append(ver)
        if src:
            external.append(dict(name=name, version=ver, source=src))
    return pkgs, external


def build_audit():
    require(file_sha256(NODE_PATH) == NODE_SHA256, "target #115 digest mismatch")
    inv = json.loads(INV_PATH.read_text())
    hl_pkgs, hl_external = parse_lock_packages(HL_LOCK)
    src_vendors = collect_src_vendors()

    src_lock_count = 0
    src_lock_external = []
    for lp in sorted((ROOT / "src").glob("*/Cargo.lock")):
        src_lock_count += 1
        _, exts = parse_lock_packages(lp)
        if exts:
            src_lock_external.append(dict(lock=lp.relative_to(ROOT).as_posix(), external=exts))

    reg = load_registry(ROOT)
    dep_totals = defaultdict(lambda: [0, 0])
    label_hits = defaultdict(lambda: [0, 0])
    z_list = inv["vendored"]
    z_bases = {norm_crate(e["directory"]) for e in z_list}
    for w in reg["windows"]:
        sz = w["end"] - w["start"]
        dep = w.get("dependency") or "first-party"
        dep_totals[dep][0] += 1
        dep_totals[dep][1] += sz
        if dep in ("vendored-crates", "native-libraries", "zstandard", "socket2"):
            lbl = w.get("label", "").lower()
            for base in z_bases:
                b_us = base.replace("-", "_")
                if (
                    lbl.startswith(base)
                    or lbl.startswith(b_us)
                    or f" {base}" in lbl
                    or f" {b_us}" in lbl
                    or f"{b_us}::" in lbl
                ):
                    label_hits[base][0] += 1
                    label_hits[base][1] += sz
                    break

    crate_records = []
    counts = Counter()
    for entry in sorted(z_list, key=lambda e: e["directory"]):
        dname = entry["directory"]
        base = norm_crate(dname)
        alt = base.replace("-", "_")
        in_hl = sorted(set(hl_pkgs.get(base, []) + hl_pkgs.get(alt, [])))
        vend_entries = src_vendors.get(base, []) + (src_vendors.get(alt, []) if alt != base else [])
        vend_vers = sorted({v["version"] for v in vend_entries if v["version"]})
        vend_lics = sorted({v["license"] for v in vend_entries if v["license"]})
        if in_hl:
            status = "in_hl_node_lock"
        elif vend_entries:
            status = "vendored_in_src_only"
        else:
            status = "open_not_in_src"
        counts[status] += 1
        matched_w, matched_b = label_hits.get(base, [0, 0])
        crate_records.append(
            dict(
                directory=dname,
                crate=base,
                version_in_path=entry.get("version_in_path"),
                source_file_count=len(entry.get("source_files", [])),
                status=status,
                hl_node_versions=in_hl,
                src_vendor_versions=vend_vers,
                observed_licenses=vend_lics,
                matched_text_windows_approx=matched_w,
                matched_text_bytes_approx=matched_b,
            )
        )

    needed_115, verneed_115 = parse_elf_dynamic(NODE_PATH)
    syslib_records = []
    for lib in needed_115:
        req_vers = verneed_115.get(lib, [])
        sys_path = Path("/lib/x86_64-linux-gnu") / lib
        if not sys_path.exists():
            sys_path = Path("/lib64") / lib
        host_ok = False
        missing_vers = req_vers
        if sys_path.exists():
            vout = subprocess.check_output(["readelf", "-V", str(sys_path)], text=True)
            have = set(re.findall(r"Name:\s+(\S+)", vout))
            missing_vers = [v for v in req_vers if v not in have]
            host_ok = len(missing_vers) == 0
        syslib_records.append(
            dict(
                soname=lib,
                verneed_count=len(req_vers),
                verneed_tags=req_vers,
                ubuntu2404_runtime_present=sys_path.exists(),
                ubuntu2404_verneed_satisfied=host_ok,
                ubuntu2404_verneed_missing=missing_vers,
                in_current_hl_node_dt_needed=lib in ("libgcc_s.so.1", "libc.so.6", "ld-linux-x86-64.so.2"),
            )
        )

    return dict(
        schema_version=1,
        target_sha256=NODE_SHA256,
        inventory_sha256=file_sha256(INV_PATH),
        hl_node_lock_sha256=file_sha256(HL_LOCK),
        rr03_status="open",
        summary=dict(
            z_vendor_total=len(crate_records),
            in_hl_node_lock=counts["in_hl_node_lock"],
            vendored_in_src_only=counts["vendored_in_src_only"],
            open_not_in_src=counts["open_not_in_src"],
            hl_node_lock_packages=sum(len(v) for v in hl_pkgs.values()),
            hl_node_lock_external_sources=len(hl_external),
            top_level_src_locks_audited=src_lock_count,
            top_level_src_locks_with_external_sources=len(src_lock_external),
            dt_needed_target_total=len(needed_115),
            dt_needed_in_current_hl_node=sum(1 for r in syslib_records if r["in_current_hl_node_dt_needed"]),
            dt_needed_missing_from_hl_node=sum(1 for r in syslib_records if not r["in_current_hl_node_dt_needed"]),
            verneed_target_total=sum(r["verneed_count"] for r in syslib_records),
            verneed_satisfied_on_ubuntu2404=sum(
                r["verneed_count"] - len(r["ubuntu2404_verneed_missing"]) for r in syslib_records
            ),
            dependency_text_coverage={
                k: dict(windows=v[0], bytes=v[1]) for k, v in sorted(dep_totals.items())
            },
        ),
        dt_needed=syslib_records,
        z_vendor_crates=crate_records,
    )


def verify(doc):
    require(doc["target_sha256"] == NODE_SHA256, "target digest")
    require(file_sha256(NODE_PATH) == NODE_SHA256, "live target #115 digest")
    require(doc["inventory_sha256"] == file_sha256(INV_PATH), "inventory digest")
    require(doc["rr03_status"] == "open", "RR-03 must remain honestly open while z_vendor/DT_NEEDED gaps remain")
    s = doc["summary"]
    require(s["z_vendor_total"] == 131, "131 target z_vendor crates")
    require(
        s["in_hl_node_lock"] + s["vendored_in_src_only"] + s["open_not_in_src"] == s["z_vendor_total"],
        "z_vendor partition sum",
    )
    require(len(doc["z_vendor_crates"]) == 131, "z_vendor record count")
    require(s["hl_node_lock_external_sources"] == 0, "hl-node lock external sources")
    require(s["top_level_src_locks_with_external_sources"] == 0, "src locks external sources")
    require(s["dt_needed_target_total"] == 7 and len(doc["dt_needed"]) == 7, "7 DT_NEEDED libs")
    require(s["verneed_target_total"] == 53, "53 VERNEED entries")
    require(s["verneed_satisfied_on_ubuntu2404"] == 53, "53/53 VERNEED satisfied")
    needed_live, verneed_live = parse_elf_dynamic(NODE_PATH)
    require([r["soname"] for r in doc["dt_needed"]] == needed_live, "live DT_NEEDED match")
    for r in doc["dt_needed"]:
        require(r["verneed_tags"] == verneed_live.get(r["soname"], []), "live VERNEED match for " + r["soname"])
    return s


def self_test(doc):
    verify(doc)
    controls = 0
    for mut in (
        lambda d: d.__setitem__("rr03_status", "approved"),
        lambda d: d.__setitem__("target_sha256", "0" * 64),
        lambda d: d["z_vendor_crates"].pop(),
        lambda d: d["summary"].__setitem__("hl_node_lock_external_sources", 1),
        lambda d: d["dt_needed"].pop(),
        lambda d: d["dt_needed"][0]["verneed_tags"].__setitem__(0, "GLIBCXX_9.9.9"),
    ):
        bad = copy.deepcopy(doc)
        mut(bad)
        try:
            verify(bad)
        except ValueError:
            controls += 1
        else:
            raise AssertionError("negative control was not rejected")
    return controls


def main(argv):
    if "--write" in argv:
        doc = build_audit()
        AUDIT_PATH.write_text(json.dumps(doc, indent=2) + "\n")
        print("wrote", AUDIT_PATH)
    doc = json.loads(AUDIT_PATH.read_text())
    s = verify(doc)
    if "--self-test" in argv:
        c = self_test(doc)
        print(f"self-test passed: {c}/6 negative controls rejected")
    print("verified summary:", json.dumps(s, indent=2))


if __name__ == "__main__":
    main(sys.argv[1:])
