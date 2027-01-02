"""Rebuild check for the 4 registered SubAccount rmp windows (review follow-up, Refs #3925).

Builds the harness twice with cargo (offline, locked) and echoes every command. Checks that
all 22 rebuilt bodies equal the committed bodies.bin byte for byte in both builds. For every
relocation field of the 4 registered SubAccount windows it resolves the harness symbol (from
the object RELA entry) and the node #115 destination (decoded from the target field, GOT slots
followed), then checks: rodata fields reference equal constant bytes; within one window each
harness symbol maps to one #115 destination; called functions have equal sizes where both
sizes are known. Writes relocation_destinations.json. Run from the repository root:
    python3 research/work-items/RE-001-i3925-vaults-action-and-subaccount-serialize/rebuild_check.py
"""
import json
import os
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

PACKET = Path(__file__).resolve().parent
sys.path.insert(0, str(PACKET))
import verify as V

REGISTERED = (0x366B850, 0x366B9F0, 0x4D6DF50, 0x4D6E440)
KIND = {2: "PC32", 4: "PLT32", 9: "GOTPCREL", 41: "GOTPCRELX", 42: "REX_GOTPCRELX"}
GOT_KINDS = (9, 41, 42)


def run(cmd, env=None):
    print("$ " + " ".join(cmd), flush=True)
    p = subprocess.run(cmd, env=env, cwd=str(V.ROOT), capture_output=True, text=True)
    lines = [l for l in (p.stdout + p.stderr).splitlines() if l.strip()]
    for l in lines[-2:]:
        print("  " + l.strip())
    if p.returncode:
        sys.exit(p.returncode)
    return p


def build(out):
    env = os.environ.copy()
    env["CARGO_TARGET_DIR"] = str(out / "t")
    env["RUSTFLAGS"] = "-C save-temps"
    print("env CARGO_TARGET_DIR=<tmpdir>/t RUSTFLAGS=\"-C save-temps\"")
    manifest = str((V.HARNESS_DIR / "Cargo.toml").relative_to(V.ROOT))
    run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "--manifest-path", manifest], env)
    return sorted((out / "t/release/deps").glob("hl_node115_vaults_action_ser-*.rcgu.o"))


def symtab(raw):
    secs = V.parse_elf_sections(raw)
    st = [s for s in secs if s[1] == 2][0]
    strtab = secs[st[6]]
    syms = []
    for i in range(st[5] // 24):
        nm, info, _o, shndx, val, size = struct.unpack_from("<IBBHQQ", raw, st[4] + i * 24)
        end = raw.find(b"\0", strtab[4] + nm)
        syms.append((raw[strtab[4] + nm:end].decode("latin1"), info, shndx, val, size))
    return secs, syms


def object_index(objs):
    defined = {}
    for o in objs:
        raw = o.read_bytes()
        if raw[:4] != b"\x7fELF":
            continue
        secs, syms = symtab(raw)
        for s in syms:
            if s[0] and s[2] not in (0, 0xFFF1, 0xFFF2) and (s[1] & 0xF) == 2:
                defined.setdefault(s[0], s[4])
    return defined


def harness_relocs(objs, symbol):
    for o in objs:
        raw = o.read_bytes()
        if raw[:4] != b"\x7fELF":
            continue
        secs, syms = symtab(raw)
        hit = [s for s in syms if s[0] == symbol and s[2] not in (0, 0xFFF1, 0xFFF2)]
        if not hit:
            continue
        _n, _i, shndx, val, size = hit[0]
        out = []
        for rs in (s for s in secs if s[1] == 4 and s[7] == shndx):
            for j in range(rs[5] // 24):
                off, info, add = struct.unpack_from("<QQq", raw, rs[4] + j * 24)
                if not val <= off < val + size:
                    continue
                sname, sinfo, sshndx, sval, _ss = syms[info >> 32]
                rec = {"offset": off - val, "kind": info & 0xFFFFFFFF, "addend": add}
                if (sinfo & 0xF) == 3:
                    sec = secs[sshndx]
                    rec["symbol"] = "section " + sec[0]
                    if sec[0].startswith(".rodata") and sec[5] <= 64:
                        rec["const_bytes"] = raw[sec[4]:sec[4] + sec[5]]
                        rec["const_ref"] = sval + add + 4
                else:
                    rec["symbol"] = sname
                    sec = secs[sshndx] if sshndx < len(secs) else None
                    if sec and sec[0].startswith(".rodata") and 0 < _ss <= 64:
                        rec["const_bytes"] = raw[sec[4] + sval:sec[4] + sval + _ss]
                        rec["const_ref"] = add + 4
                out.append(rec)
        return sorted(out, key=lambda r: r["offset"])
    raise SystemExit("symbol not found: " + symbol)


def main():
    blob = V.TARGET_BIN.read_bytes()
    if not (V.sha256_bytes(blob) == V.TARGET_SHA256):
        raise AssertionError()
    fde = V.load_fde_map()
    secs = V.sections(blob)

    def file_off(va):
        for s in secs:
            if s["address"] and s["address"] <= va < s["address"] + s["size"] and s.get("type") != 8:
                return s["offset"] + va - s["address"]
        return None

    got = {}
    for s in secs:
        if s["type"] == 4:
            for j in range(s["size"] // 24):
                off, info, add = struct.unpack_from("<QQq", blob, s["offset"] + j * 24)
                got[off] = (info & 0xFFFFFFFF, add)

    for cmd in (["rustc", "+1.95.0", "-vV"], ["cargo", "+1.95.0", "-V"]):
        run(cmd)
        print("  " + subprocess.check_output(cmd, text=True).splitlines()[0])
    committed = (PACKET / "bodies.bin").read_bytes()
    records = json.loads((PACKET / "records.json").read_text())["records"]
    builds = []
    for tag in ("a", "b"):
        with tempfile.TemporaryDirectory(prefix="sa_rebuild_" + tag + "_") as d:
            objs = build(Path(d))
            bodies, recs = V.match_all_targets(V.extract_compiled_functions(objs), blob, fde)
            print("build %s: %d objects, %d/22 records matched, bodies sha256=%s" % (tag, len(objs), len(recs), V.sha256_bytes(bodies)))
            same = all(committed[r["body_offset"]:r["body_offset"] + r["size"]] ==
                       bodies[n["body_offset"]:n["body_offset"] + n["size"]]
                       for r, n in zip(records, recs))
            print("build %s: every rebuilt body equal to committed bodies.bin: %s" % (tag, same))
            if not (same):
                raise AssertionError()
            if tag == "a":
                defined = object_index(objs)
                resolved = {n["start"]: harness_relocs(objs, n["symbol"]) for n in recs if n["start"] in REGISTERED}
            builds.append(bodies)
    if not (builds[0] == builds[1]):
        raise AssertionError()
    print("double build: bodies byte-identical: True")

    out, fails = [], 0
    for rec in records:
        if rec["start"] not in REGISTERED:
            continue
        va = rec["start"]
        rels = resolved[va]
        if not ([(r["offset"], r["kind"], r["addend"]) for r in rels] == \
               [(r["offset"], r["kind"], r["addend"]) for r in rec["relocations"]]):
            raise AssertionError(hex(va))
        tbody = blob[file_off(va):file_off(va) + rec["size"]]
        seen, rows = {}, []
        for r in rels:
            field = va + r["offset"]
            disp = struct.unpack_from("<i", tbody, r["offset"])[0]
            dest = field + 4 + disp + (-4 - r["addend"])
            row = {"offset": r["offset"], "kind": KIND.get(r["kind"], str(r["kind"])), "addend": r["addend"],
                   "harness_symbol": r["symbol"], "target_field_va": hex(field)}
            final = dest
            if r["kind"] in GOT_KINDS:
                row["target_got_slot"] = hex(dest)
                rtype, radd = got.get(dest, (None, 0))
                row["target_got_reloc"] = rtype
                final = radd if rtype == 8 else 0
            row["target_destination"] = hex(final)
            if "const_bytes" in r:
                cb = r["const_bytes"][r["const_ref"]:] if r["const_ref"] < len(r["const_bytes"]) else b""
                fo = file_off(field + 4 + disp)
                tb = blob[fo:fo + len(cb)] if fo is not None else b""
                row["const_bytes"] = cb.decode("latin1")
                row["const_equal"] = cb == tb
                fails += not row["const_equal"]
            if r["kind"] in (4,) + GOT_KINDS and final in fde:
                row["target_callee_size"] = fde[final] - final
                hs = defined.get(r["symbol"])
                if hs is not None:
                    row["harness_callee_size"] = hs
                    row["callee_size_equal"] = hs == row["target_callee_size"]
            prev = seen.setdefault((r["symbol"], r["addend"]), final)
            row["consistent"] = prev == final
            fails += not row["consistent"]
            rows.append(row)
        out.append({"start_va": hex(va), "size": rec["size"], "label": rec["label"], "fields": rows})
        n_const = sum(1 for x in rows if "const_equal" in x)
        n_calls = sum(1 for x in rows if "callee_size_equal" in x)
        n_ceq = sum(1 for x in rows if x.get("callee_size_equal"))
        print("%s %d B: %d relocation fields resolved; %d rodata consts equal of %d; callee sizes equal %d of %d known; consistent %d of %d" % (
            hex(va), rec["size"], len(rows), sum(1 for x in rows if x.get("const_equal")), n_const, n_ceq, n_calls,
            sum(1 for x in rows if x["consistent"]), len(rows)))
        for x in rows:
            print("  +%-3d %-13s %-14s %s%s" % (x["offset"], x["kind"], x["target_destination"], x["harness_symbol"][:90],
                  ("  const=%r eq=%s" % (x["const_bytes"], x["const_equal"])) if "const_bytes" in x else
                  ("  size t=%s h=%s" % (x.get("target_callee_size"), x.get("harness_callee_size"))) if "target_callee_size" in x else ""))
    (PACKET / "relocation_destinations.json").write_text(json.dumps(out, indent=1) + "\n")
    print("fields resolved: %d; failures: %d" % (sum(len(w["fields"]) for w in out), fails))
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    main()
