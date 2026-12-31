"""Verify Node #115 node-runtime Batch 1 FDEs against compiled Rust 1.95.0 bodies.

Pure Python stdlib + GNU binutils (objdump, nm, readelf) + repo tools/fde_extents.py.
No third-party Python packages (no capstone, no pyelftools).
The captured hl-node binary is read as static data only and is never executed.

Usage:
  python3 -B verify.py --check
  python3 -B verify.py --build DIR --check
  python3 -B verify.py --build DIR --write
"""
import argparse
import hashlib
import json
import os
import re
import struct
import subprocess
import sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402
import fde_extents  # noqa: E402

TARGET = ROOT / "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
INSN_RE = re.compile(r"^\s*([0-9a-f]+):\s+((?:[0-9a-f]{2}\s)+)\s*(.*)$")
RIP_RE = re.compile(r"\[rip([+-]0x[0-9a-f]+)\](?:\s*#\s*([0-9a-f]+))?")
BRANCH_RE = re.compile(r"^(call|j[a-z]+)\s+([0-9a-f]+)\b")


def _strict_object_pairs_221_0104(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


class Elf:
    def __init__(self, path):
        self.path = Path(path)
        self.data = self.path.read_bytes()
        phoff, = struct.unpack_from("<Q", self.data, 0x20)
        phnum, = struct.unpack_from("<H", self.data, 0x38)
        self.loads = []
        for i in range(phnum):
            kind, _, offset, vaddr, _, filesz, _, _ = struct.unpack_from(
                "<IIQQQQQQ", self.data, phoff + 56 * i
            )
            if kind == 1:
                self.loads.append((vaddr, offset, filesz))
        self.fdes = {r["start"]: r for r in fde_extents.eh_frame_records(self.data)[1]}

    def read(self, va, size):
        for vaddr, offset, filesz in self.loads:
            if vaddr <= va < vaddr + filesz:
                return self.data[offset + va - vaddr : offset + min(va - vaddr + size, filesz)]
        raise KeyError(hex(va))

    def call_sites(self, start):
        lsda = self.fdes[start].get("lsda")
        if not lsda:
            return None
        d, p = self.read(lsda, 4096), 2

        def uleb(idx):
            r = s = 0
            while True:
                b = d[idx]
                idx += 1
                r |= (b & 0x7F) << s
                s += 7
                if b < 0x80:
                    return r, idx

        require(d[0] == 0xFF, "LPStart encoding")
        if d[1] != 0xFF:
            _, p = uleb(p)
        require(d[p] == 1, "call-site encoding")
        n, p = uleb(p + 1)
        end, rows = p + n, []
        while p < end:
            row = []
            for _ in range(4):
                v, p = uleb(p)
                row.append(v)
            rows.append(row)
        return rows


def objdump_fields(elf_path, base, size):
    out = subprocess.run(
        [
            "objdump",
            "-d",
            "-M",
            "intel",
            "--insn-width=16",
            "--start-address=" + hex(base),
            "--stop-address=" + hex(base + size),
            str(elf_path),
        ],
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    rows = []
    covered = 0
    for line in out.splitlines():
        m = INSN_RE.match(line)
        if not m:
            continue
        addr = int(m.group(1), 16)
        raw = bytes.fromhex(m.group(2))
        text = m.group(3).strip()
        if not (base <= addr < base + size):
            continue
        off = addr - base
        covered += len(raw)
        bm = BRANCH_RE.match(text)
        if bm:
            dest = int(bm.group(2), 16)
            if not (base <= dest < base + size):
                require(len(raw) >= 5, "short branch leaves function at " + hex(addr))
                rows.append((off + len(raw) - 4, "branch", dest))
            continue
        rm = RIP_RE.search(text)
        if rm:
            disp = int(rm.group(1), 16)
            dest = int(rm.group(2), 16) if rm.group(2) else (addr + len(raw) + disp)
            disp_bytes = struct.pack("<I", disp & 0xFFFFFFFF)
            idx = raw.rfind(disp_bytes)
            require(idx >= 0, "could not locate disp32 at " + hex(addr))
            rows.append((off + idx, "rip", dest))
    require(covered == size, "objdump covered %d != %d at %s" % (covered, size, hex(base)))
    return rows


def field_bytes(rows):
    return {k for row in rows for k in range(row[0], row[0] + 4)}


def zeroed(code, rows):
    out = bytearray(code)
    for k in field_bytes(rows):
        out[k] = 0
    return bytes(out)


def build_model(build_dir):
    env = dict(os.environ, CARGO_TARGET_DIR=str(build_dir))
    subprocess.run(
        [
            "cargo",
            "build",
            "--release",
            "--offline",
            "--manifest-path",
            str(PACKET / "model/Cargo.toml"),
        ],
        check=True,
        env=env,
        capture_output=True,
        text=True,
    )
    so = build_dir / "release/libagy_runtime_batch1.so"
    require(so.is_file(), "missing compiled cdylib " + str(so))
    return so


class ModelElf(Elf):
    def __init__(self, path):
        super().__init__(path)
        self.named = {}
        self.at = {}
        self.slots = {}
        for line in subprocess.run(
            ["nm", "-S", str(path)], check=True, capture_output=True, text=True
        ).stdout.splitlines():
            parts = line.split()
            if len(parts) >= 3:
                try:
                    addr = int(parts[0], 16)
                except ValueError:
                    continue
                self.at.setdefault(addr, []).append(parts[-1])
                if len(parts) == 4:
                    self.named[parts[3]] = (addr, int(parts[1], 16))
        for line in subprocess.run(
            ["readelf", "-rW", str(path)], check=True, capture_output=True, text=True
        ).stdout.splitlines():
            parts = line.split()
            if len(parts) >= 4 and parts[2] == "R_X86_64_RELATIVE":
                self.slots[int(parts[0], 16)] = int(parts[3], 16)
            elif len(parts) >= 5 and parts[2] in ("R_X86_64_GLOB_DAT", "R_X86_64_JUMP_SLOT"):
                self.slots[int(parts[0], 16)] = parts[4].split("@")[0]

    def destination(self, dest):
        if dest in self.slots:
            s = self.slots[dest]
            return "slot:" + (sorted(self.at.get(s, [hex(s)]))[0] if isinstance(s, int) else s)
        return sorted(self.at.get(dest, ["addr:" + hex(dest)]))[0]


def compare_one(target, start, size, body, body_offset):
    require(
        start in target.fdes and target.fdes[start]["end"] - start == size,
        "not a whole FDE at " + hex(start),
    )
    code = target.read(start, size)
    rows = objdump_fields(target.path, start, size)
    require(len(body) == size, "length differs at " + hex(start))
    mask = field_bytes(rows)
    outside = [k for k in range(size) if k not in mask and code[k] != body[k]]
    require(not outside, "non-relocation bytes differ at %s: %s" % (hex(start), outside[:8]))
    require(all(body[k] == 0 for k in mask), "relocation field not zero at " + hex(start))
    rels = [
        {"offset": off, "kind": 4 if kind == "branch" else 2, "addend": -4, "width": 4}
        for off, kind, _ in rows
    ]
    bp = byte_progress.compare(body, code, rels)
    require(bp["relocation_qualified"], "byte_progress rejected " + hex(start))
    return {
        "start": start,
        "end": start + size,
        "source_offset": body_offset,
        "target_body_sha256": sha256(code),
        "source_body_sha256": sha256(body),
        "bytes": size,
        "relocation_bytes": len(mask),
        "non_relocation_bytes": size - len(mask),
        "non_relocation_differences": 0,
        "relocations": rels,
        "target_destinations": [hex(dest) for _, _, dest in rows],
    }


def derive(functions, blob, model):
    target = Elf(TARGET)
    require(sha256(target.data) == TARGET_SHA256, "target hl-node SHA-256 mismatch")
    out_blob = bytearray()
    records = []
    for f in functions:
        start = int(f["start"], 16)
        size = int(f["bytes"])
        sym = f["symbol"]
        body = None if blob is None else blob[len(out_blob) : len(out_blob) + size]
        m_rows = None
        m_va = None
        if model is not None:
            require(sym in model.named, "missing symbol " + sym)
            m_va, m_sz = model.named[sym]
            require(m_sz == size, "symbol %s size %d != %d" % (sym, m_sz, size))
            m_code = model.read(m_va, size)
            m_rows = objdump_fields(model.path, m_va, size)
            fresh = zeroed(m_code, m_rows)
            require(body is None or fresh == body, "fresh build differs for " + sym)
            body = fresh
        rec = compare_one(target, start, size, body, len(out_blob))
        rec["id"] = f["id"]
        rec["symbol"] = sym
        rec["component"] = f["component"]
        rec["role"] = f["role"]
        rec["owner_evidence"] = f["owner_evidence"]
        if model is not None:
            require(
                [r[0] for r in m_rows] == [r["offset"] for r in rec["relocations"]],
                "relocation offsets differ for " + sym,
            )
            pairs = {}
            for t_dest, (_, _, m_dest) in zip(rec["target_destinations"], m_rows):
                m_name = model.destination(m_dest)
                if t_dest in pairs:
                    require(pairs[t_dest] == m_name, "non-1:1 destination " + t_dest)
                pairs[t_dest] = m_name
            require(len(pairs) == len(set(pairs.values())), "duplicate model destination in " + sym)
            rec["operand_pairs"] = pairs
            m_sites = model.call_sites(m_va)
            t_sites = target.call_sites(start)
            rec["lsda_call_sites"] = None if m_sites is None else len(m_sites)
            rec["lsda_equal"] = m_sites == t_sites
            require(rec["lsda_equal"], "LSDA mismatch for %s: %s vs %s" % (sym, m_sites, t_sites))
        records.append(rec)
        out_blob += body
    return bytes(out_blob), records, target


def run_controls(records, blob, target):
    fixed_rejected = 0
    for r in records:
        body = blob[r["source_offset"] : r["source_offset"] + r["bytes"]]
        code = target.read(r["start"], r["bytes"])
        mask = {k for rel in r["relocations"] for k in range(rel["offset"], rel["offset"] + 4)}
        for k in range(r["bytes"]):
            if k not in mask:
                require((body[k] ^ 1) != code[k], "flipped fixed byte accepted at %s+%d" % (hex(r["start"]), k))
                fixed_rejected += 1
    require(
        fixed_rejected == sum(r["non_relocation_bytes"] for r in records),
        "incomplete fixed-byte negative control",
    )
    reloc_dropped = 0
    for r in records:
        if r["relocations"]:
            body = blob[r["source_offset"] : r["source_offset"] + r["bytes"]]
            code = target.read(r["start"], r["bytes"])
            bp = byte_progress.compare(body, code, r["relocations"][1:])
            require(not bp["relocation_qualified"], "dropped reloc still passed at " + hex(r["start"]))
            reloc_dropped += 1
    shifted = 0
    for r in records:
        body = blob[r["source_offset"] : r["source_offset"] + r["bytes"]]
        code = target.read(r["start"] + 1, r["bytes"])
        bp = byte_progress.compare(body, code, r["relocations"])
        require(not bp["relocation_qualified"], "shifted window passed at " + hex(r["start"]))
        shifted += 1
    return fixed_rejected, reloc_dropped, shifted


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--build", metavar="DIR")
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--check", action="store_true")
    g.add_argument("--write", action="store_true")
    args = ap.parse_args()

    functions = json.loads((PACKET / "functions.json").read_text())
    model = ModelElf(build_model(Path(args.build).resolve())) if args.build else None
    require(not args.write or model is not None, "--write requires --build")

    blob, records, target = derive(
        functions,
        None if args.write else (PACKET / "bodies.bin").read_bytes(),
        model,
    )
    if args.write:
        rustc_ver = subprocess.run(
            ["rustc", "--version"], check=True, capture_output=True, text=True
        ).stdout.strip()
        doc = {
            "target_sha256": TARGET_SHA256,
            "toolchain": rustc_ver,
            "records": records,
        }
        (PACKET / "bodies.bin").write_bytes(blob)
        (PACKET / "records.json").write_text(json.dumps(doc, indent=2) + "\n")

    stored = json.loads((PACKET / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_221_0104)["records"]
    require(len(stored) == len(records), "record count mismatch")
    for old, new in zip(stored, records):
        for k, v in new.items():
            require(old.get(k) == v, "record mismatch at %s field %s" % (hex(new["start"]), k))

    fixed_rej, reloc_drop, shifted = run_controls(records, blob, target)
    for r in stored:
        print(
            "%s..%s (%d B, %d fixed, %d relocs, LSDA=%s) | %s"
            % (
                hex(r["start"]),
                hex(r["end"]),
                r["bytes"],
                r["non_relocation_bytes"],
                len(r["relocations"]),
                "equal" if r["lsda_equal"] else "DIFF",
                r["symbol"],
            )
        )
    print(
        "PASS %d FDEs, %d B total, %d fixed-byte controls, %d reloc-drop controls, %d shift-window controls, build=%s"
        % (
            len(records),
            sum(r["bytes"] for r in records),
            fixed_rej,
            reloc_drop,
            shifted,
            "fresh" if model else "check-only",
        )
    )


if __name__ == "__main__":
    main()
