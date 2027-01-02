#!/usr/bin/env python3
"""Unit tests for the node115 lu bintableinit caller walk rsp ret 4sites
verifier. Tamper controls run first: each must make the verifier fail.
Then a clean temp copy must pass, plus regeneration and independent
recounts. The temp copy hardlinks the 105MB binary instead of copying
it (copying as a fallback); the verifier refuses symlinked paths, and
a hardlink is the same regular file, so this is faithful and fast.
Temp layout mirrors the repo (tools/, tests/, research/work-items/<slug>/,
artifacts/node/115/) so MANIFEST's ../../../ references resolve.
"""

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, ".."))
SLUG = "RE-001-node115-lu-bintableinit-caller-4sites-walk-rsp-ret"
PACKET = os.path.join(ROOT, "research", "work-items", SLUG)
VERIFIER = os.path.join(ROOT, "tools",
                        "node115_lu_bintableinit_caller_walk_rsp_ret_4sites.py")
TESTS_FILE = os.path.join(
    ROOT, "tests", "test_node115_lu_bintableinit_caller_walk_rsp_ret_4sites.py")
BINARY = os.path.join(ROOT, "artifacts", "node", "115", "hl-node")

PRIOR_CORPUS = os.path.join(ROOT, "tools", "node115_prior_corpus.py")
# Importing this test mutates neither os.environ nor sys.path.  The
# temp-copy verifier still reads the pinned prior corpus from the real
# root (its disjointness scan uses that authenticated public snapshot
# instead of a private worktree glob), but run_verifier passes that
# root explicitly in the child process environment only.

PASS = 0
FAIL = 0


def check(name, ok, detail=""):
    global PASS, FAIL
    if ok:
        PASS += 1
        print("PASS: %s" % name)
    else:
        FAIL += 1
        print("FAIL: %s %s" % (name, detail))


def make_temp_copy():
    tmp = tempfile.mkdtemp(prefix="hl282test-")
    tools = os.path.join(tmp, "tools")
    tests = os.path.join(tmp, "tests")
    pkt = os.path.join(tmp, "research", "work-items", SLUG)
    art = os.path.join(tmp, "artifacts", "node", "115")
    os.makedirs(tools)
    os.makedirs(tests)
    os.makedirs(pkt)
    os.makedirs(art)
    shutil.copy(VERIFIER, tools)
    shutil.copy(PRIOR_CORPUS, tools)
    shutil.copy(TESTS_FILE, tests)
    for name in sorted(os.listdir(PACKET)):
        shutil.copy(os.path.join(PACKET, name), pkt)
    try:
        os.link(BINARY, os.path.join(art, "hl-node"))
    except OSError:
        shutil.copyfile(BINARY, os.path.join(art, "hl-node"))
    return tmp


def run_verifier(tmp):
    v = os.path.join(tmp, "tools",
                     "node115_lu_bintableinit_caller_walk_rsp_ret_4sites.py")
    env = dict(os.environ)
    env["NODE115_PRIOR_ROOT"] = ROOT
    r = subprocess.run([sys.executable, v], env=env,
                       capture_output=True, text=True, timeout=900)
    return r.returncode, r.stdout


def test_tamper_hex_flip():
    tmp = make_temp_copy()
    try:
        p = os.path.join(tmp, "research", "work-items", SLUG,
                         "bintableinit_caller_walk_rsp_ret_4sites.hex")
        b = bytearray(open(p, "rb").read())
        b[100] ^= 0xFF
        open(p, "wb").write(bytes(b))
        rc, _ = run_verifier(tmp)
        check("tamper hex flip fails verifier", rc != 0, rc)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_tamper_strict_count():
    tmp = make_temp_copy()
    try:
        p = os.path.join(tmp, "research", "work-items", SLUG,
                         "records.json")
        rec = json.load(open(p))
        rec["window"]["strict"] = 378
        json.dump(rec, open(p, "w"))
        rc, _ = run_verifier(tmp)
        check("tamper strict-count fails verifier", rc != 0, rc)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_tamper_call_site():
    tmp = make_temp_copy()
    try:
        p = os.path.join(tmp, "research", "work-items", SLUG, "records.json")
        rec = json.load(open(p))
        rec["bin_table_init_sites"][0]["site"] = "0x636bf97"
        json.dump(rec, open(p, "w"))
        rc, _ = run_verifier(tmp)
        check("tamper call-site fails verifier", rc != 0, rc)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_tamper_injected_overlap():
    tmp = make_temp_copy()
    try:
        p = os.path.join(tmp, "research", "work-items", SLUG, "records.json")
        rec = json.load(open(p))
        # a fake prior packet overlapping this window must collide
        other = os.path.join(tmp, "research", "work-items",
                             "RE-001-fake-overlap-115")
        os.makedirs(other)
        json.dump({"exhibits": [{"name": "x",
                                 "range": "0x636c000..0x636c100"}]},
                  open(os.path.join(other, "records.json"), "w"))
        rc, _ = run_verifier(tmp)
        check("tamper injected overlap fails verifier", rc != 0, rc)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_clean_copy_passes():
    tmp = make_temp_copy()
    try:
        rc, out = run_verifier(tmp)
        check("clean temp copy passes", rc == 0, out[-500:])
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_regenerate_hex():
    data = open(BINARY, "rb").read()
    start, end = 0x636BD90, 0x636C49C
    regen = data[start - 0x1000:end - 0x1000]
    exhibit = open(os.path.join(
        PACKET, "bintableinit_caller_walk_rsp_ret_4sites.hex"), "rb").read()
    check("regenerate hex", regen == exhibit)


def test_regenerate_objdump_strict():
    r = subprocess.run(["objdump", "-d", "--start-address=0x636bd90",
                        "--stop-address=0x636c49c", BINARY],
                       capture_output=True, text=True, check=True)
    strict_re = re.compile(r"^\s*[0-9a-f]+:\t[0-9a-f ]+\t[a-z]")
    n = sum(1 for l in r.stdout.splitlines() if strict_re.match(l))
    check("regenerate objdump strict", n == 379, n)


def test_independent_census():
    text = open(os.path.join(
        PACKET, "bintableinit_caller_walk_rsp_ret_4sites.objdump.txt")).read()
    strict_re = re.compile(r"^\s*[0-9a-f]+:\t[0-9a-f ]+\t[a-z]")
    calls = len(re.findall(r"\tcall\s", text))
    # count call lines only among strict lines (call appears only there)
    strict = [l for l in text.splitlines() if strict_re.match(l)]
    ncalls = sum(1 for l in strict if "\tcall\t" in l or "\tcall " in l)
    nbti = sum(1 for l in strict if "\tcall" in l and "63d9880" in l)
    nmiss = sum(1 for l in strict if "\tcall" in l and "63d9700" in l)
    nret = sum(1 for l in strict if re.search(r"\tret\s*$", l))
    check("independent census",
          len(strict) == 379 and ncalls == 9 and nbti == 4 and
          nmiss == 4 and nret == 1,
          (len(strict), ncalls, nbti, nmiss, nret))


def test_manifest_temp_copy():
    tmp = make_temp_copy()
    try:
        pkt = os.path.join(tmp, "research", "work-items", SLUG)
        r = subprocess.run(["sha256sum", "-c", "MANIFEST.sha256"],
                           cwd=pkt, capture_output=True, text=True)
        check("manifest temp copy", r.returncode == 0, r.stdout[-300:])
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_self_exclusion():
    # The temp copy contains ONLY this packet in its merged tree, yet the
    # verifier must pass: its own window must not self-collide and its
    # own slug must not self-collide. (Covered by clean-copy pass, but
    # asserted explicitly here with the verifier's own output.)
    tmp = make_temp_copy()
    try:
        rc, out = run_verifier(tmp)
        check("self exclusion", rc == 0
              and "PASS disjointness NONE" in out
              and "PASS slug packet present exactly once" in out,
              out[-500:])
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_records_roundtrip():
    rec = json.load(open(os.path.join(PACKET, "records.json")))
    ok = (rec["window"]["bytes"] == 1804 and
          rec["window"]["range"] == "0x636bd90..0x636c49c" and
          rec["exhibits"][0]["range"] == "0x636bd90..0x636c49c" and
          len(rec["bin_table_init_sites"]) == 4 and
          len(rec["lu_miss_sites"]) == 4 and
          rec["prior_pointer_verified"]["verified_bytes"] == 1804)
    check("records roundtrip", ok)


def main():
    test_tamper_hex_flip()
    test_tamper_strict_count()
    test_tamper_call_site()
    test_tamper_injected_overlap()
    test_clean_copy_passes()
    test_regenerate_hex()
    test_regenerate_objdump_strict()
    test_independent_census()
    test_manifest_temp_copy()
    test_self_exclusion()
    test_records_roundtrip()
    print("PASS count: %d, FAIL count: %d" % (PASS, FAIL))
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
