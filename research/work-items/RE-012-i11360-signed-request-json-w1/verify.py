#!/usr/bin/env python3
"""Interpret node #115 signed-request JSON writer 0x2d3dd50 via tools/x86_115.py.

Target: artifacts/node/115/hl-node (Linux x86-64 node #115), SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static data interpretation only; the captured binary is never executed.
"""
import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115 as X  # noqa: E402

WRITER = 0x2D3DD50
ALLOC = 0x6355830
RALLOCX = 0x635A7A0
FREE = 0x635DE30

MEM_SLOTS = {
    0x64DF508: "memcpy",
    0x64DF568: "memmove",
    0x64DFB50: "memcmp",
}

SCRIPTED = {
    ALLOC: "alloc",
    RALLOCX: "rallocx",
    FREE: "free",
}

# Exact closed set of 20 #115 .text FDEs executed directly as target machine code.
REAL = (
    0x2317660,
    0x231DC90,
    0x231E050,
    0x2590E90,
    0x2591D90,
    0x25979F0,
    0x259EF80,
    0x25B0D90,
    0x25B4C00,
    0x25B5D60,
    0x25B6060,
    0x25BF330,
    0x2610660,
    0x26310E0,
    0x2631490,
    0x2CACA90,
    0x2D3DD50,
    0x2E06970,
    0x2E46A30,
    0x2EABB50,
)

# Tail-jumped FDEs reached via direct jmp (not call) also recorded in fdes.tsv.
TAIL_FDES = (
    0x259D570,
    0x2BD0EF0,
    0x2DD2FA0,
)

REQ_ADDR = X.HEAP_BASE + 0x1000
SER_ADDR = X.HEAP_BASE + 0x2000
VEC_ADDR = X.HEAP_BASE + 0x2100
BUMP_START = X.HEAP_BASE + 0x10000

ACTION_TAG_BASE = 0x86

# (name, action_index, r_be_hex, s_be_hex, v, nonce, vault_hex_or_None, is_frontend, expires_after_or_None)
CASES = [
    (
        "noop_zero_sig",
        0,
        "00" * 32,
        "00" * 32,
        27,
        0,
        None,
        False,
        None,
    ),
    (
        "noop_leading_zero_nibble_r_s",
        0,
        "00" * 31 + "07",
        "0a" + "00" * 30 + "1f",
        28,
        1_700_000_000_000,
        None,
        False,
        1_700_000_030_000,
    ),
    (
        "noop_high_bit_r_s_max_u64",
        0,
        "ff" * 32,
        "80" + "00" * 30 + "01",
        28,
        (1 << 64) - 1,
        None,
        False,
        (1 << 64) - 1,
    ),
    (
        "claim_rewards_vault_zero_frontend_true",
        5,
        "00" * 16 + "01" + "23" * 15,
        "00" * 31 + "00",
        27,
        42,
        "00" * 20,
        True,
        0,
    ),
    (
        "claim_rewards_vault_nonzero_no_expiry",
        5,
        "0f" + "ab" * 31,
        "10" + "cd" * 31,
        27,
        999_999,
        "0102030405060708090a0b0c0d0e0f1011121314",
        False,
        None,
    ),
    (
        "dex_abstraction_all_optional_fields",
        72,
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        "7f" + "fe" * 31,
        28,
        1234567890123,
        "0a000000000000000000000000000000000000ff",
        True,
        1234567920123,
    ),
    (
        "noop_v_edge_values_0",
        0,
        "00" * 30 + "0001",
        "00" * 30 + "0100",
        0,
        1,
        None,
        False,
        1,
    ),
    (
        "noop_v_edge_values_255",
        0,
        "00" * 29 + "0f0000",
        "00" * 29 + "100000",
        255,
        100,
        None,
        True,
        None,
    ),
    (
        "noop_real_secp256k1_sample",
        0,
        "4e9c7a12b3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e",
        "048192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f",
        27,
        1_700_000_000_001,
        "deadbeef0000000000000000000000000000cafe",
        False,
        1_700_000_030_001,
    ),
    (
        "noop_growth_past_initial_cap",
        72,
        "123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0",
        "0fedcba9876543210fedcba9876543210fedcba9876543210fedcba987654321",
        28,
        18446744073709551614,
        "fedcba9876543210fedcba9876543210fedcba98",
        True,
        18446744073709551615,
    ),
]

# Single-byte mutations directly in #115 image memory that must alter output.
CONTROLS = [
    ("skip_vault_check_invert", 0x2D3DDBD, 0x74),       # jne -> je (vaultAddress presence)
    ("skip_frontend_check_invert", 0x2D3DE19, 0x74),    # jne -> je (isFrontend presence)
    ("skip_expiry_check_invert", 0x2D3DE76, 0x75),      # je -> jne (expiresAfter presence)
    ("u256_zero_literal_len", 0x26314E5, 0x02),         # mov edx, 3 -> mov edx, 2 ("0x0" -> "0x")
    ("u256_strip_leading_nibble_off", 0x263151C, 0x00), # mov r8d, 1 -> mov r8d, 0
    ("hex_prefix_uppercase_X", 0x2EABB66, ord("X")),   # mov word ptr [rdi], 0x7830 -> 0x5830
]


def load_image():
    blob = X.BINARY.read_bytes()
    if hashlib.sha256(blob).hexdigest() != X.SHA256:
        raise X.EvidenceError("target digest mismatch")
    image = X.Image(blob)
    mem = bytearray(blob)
    for slot, target in image.relative().items():
        struct.pack_into("<Q", mem, image.offset(slot), target)
    image.blob = bytes(mem)
    return image


class NativeWriter:
    def __init__(self, image, patches=None):
        self.image = image
        self.m = m = X.Machine(image, patches or {})
        m.step_limit = 500_000
        m.real = frozenset(REAL)
        symbols = image.named[".dynsym"]["offset"]
        strings = image.named[".dynstr"]["offset"]
        for slot, _, _, sym in image.relocations():
            if slot in MEM_SLOTS:
                at = strings + struct.unpack_from("<I", image.blob, symbols + 24 * sym)[0]
                name = image.blob[at : image.blob.index(b"\0", at)].decode()
                if name != MEM_SLOTS[slot]:
                    raise X.EvidenceError(f"slot {slot:#x} is {name!r}, expected {MEM_SLOTS[slot]!r}")
                m.memory.statics[slot] = 0xF0000000 + slot
                m.slots[0xF0000000 + slot] = self._memcmp if name == "memcmp" else self._memcpy
        for va in SCRIPTED:
            fn = getattr(self, f"_f_{SCRIPTED[va]}")
            m.calls[va] = fn
            m.slots[va] = fn
        self.reset()

    def reset(self):
        self.m.memory.reset()
        self.cursor = BUMP_START
        self.allocs = {}

    def _align(self, n, align):
        a = max(align, 16)
        return (n + a - 1) & ~(a - 1)

    def _f_alloc(self, m):
        size, align = m.regs[X.RDI], m.regs[X.RSI]
        addr = self._align(self.cursor, align)
        self.cursor = addr + max(size, 16)
        self.allocs[addr] = size
        if size:
            m.memory.put_bytes(addr, b"\x00" * size)
        m.regs[X.RAX] = addr

    def _f_rallocx(self, m):
        old, new_sz = m.regs[X.RDI], m.regs[X.RSI]
        old_sz = self.allocs.get(old, 0)
        addr = self._align(self.cursor, 16)
        self.cursor = addr + max(new_sz, 16)
        data = m.memory.bytes_at(old, min(old_sz, new_sz)) if (old and old_sz) else b""
        m.memory.put_bytes(addr, data + b"\x00" * (new_sz - len(data)))
        self.allocs.pop(old, None)
        self.allocs[addr] = new_sz
        m.regs[X.RAX] = addr

    def _f_free(self, m):
        self.allocs.pop(m.regs[X.RDI], None)

    def _memcpy(self, m):
        dst, src, n = m.regs[X.RDI], m.regs[X.RSI], m.regs[X.RDX]
        if n:
            m.memory.copy(dst, src, n)
        m.regs[X.RAX] = dst

    def _memcmp(self, m):
        a = m.memory.bytes_at(m.regs[X.RDI], m.regs[X.RDX])
        b = m.memory.bytes_at(m.regs[X.RSI], m.regs[X.RDX])
        m.regs[X.RAX] = 0 if a == b else (1 if a > b else (-1 & 0xFFFFFFFF))

    def serialize(self, action_idx, r_be_hex, s_be_hex, v, nonce, vault_hex, is_frontend, expires_after, init_cap=256):
        self.reset()
        m = self.m
        req = bytearray(0x168)
        if expires_after is not None:
            struct.pack_into("<QQ", req, 0x00, 1, expires_after)
        struct.pack_into("<Q", req, 0x10, ACTION_TAG_BASE + action_idx)
        r_le = bytes.fromhex(r_be_hex)[::-1]
        s_le = bytes.fromhex(s_be_hex)[::-1]
        assert len(r_le) == 32 and len(s_le) == 32
        req[0x100:0x120] = r_le
        req[0x120:0x140] = s_le
        req[0x140] = v
        struct.pack_into("<Q", req, 0x148, nonce)
        if vault_hex is not None:
            vb = bytes.fromhex(vault_hex)
            assert len(vb) == 20
            req[0x150] = 1
            req[0x151:0x165] = vb
        req[0x165] = 1 if is_frontend else 0
        m.memory.put_bytes(REQ_ADDR, bytes(req))

        buf_addr = self._align(self.cursor, 16)
        self.cursor = buf_addr + init_cap
        self.allocs[buf_addr] = init_cap
        m.memory.put_bytes(buf_addr, b"\x00" * init_cap)
        m.memory.put_bytes(VEC_ADDR, struct.pack("<QQQ", init_cap, buf_addr, 0))
        m.memory.put_bytes(SER_ADDR, struct.pack("<Q", VEC_ADDR))

        m.run(WRITER, {X.RDI: REQ_ADDR, X.RSI: SER_ADDR})
        if m.regs[X.RAX] != 0:
            raise RuntimeError(f"0x2d3dd50 returned error ptr {m.regs[X.RAX]:#x}")
        cap, ptr, length = struct.unpack("<QQQ", m.memory.bytes_at(VEC_ADDR, 24))
        out = m.memory.bytes_at(ptr, length).decode("utf-8")
        # Sanity check valid UTF-8 JSON
        json.loads(out)
        return out


def run_all(image, patches=None):
    nw = NativeWriter(image, patches)
    rows = []
    for case in CASES:
        name, idx, r_hex, s_hex, v, nonce, vault, fe, exp = case
        init_cap = 16 if name == "noop_growth_past_initial_cap" else 256
        out = nw.serialize(idx, r_hex, s_hex, v, nonce, vault, fe, exp, init_cap=init_cap)
        rows.append(
            "\t".join([
                name,
                str(idx),
                r_hex,
                s_hex,
                str(v),
                str(nonce),
                vault or "-",
                "1" if fe else "0",
                "-" if exp is None else str(exp),
                out,
            ])
        )
    return rows, nw.m.seen


def build_fdes(image, visited):
    all_fdes = {}
    for va in sorted(set(REAL) | set(TAIL_FDES)):
        s, e = image.fde(va)
        all_fdes[s] = e
    for va in visited:
        s, e = image.fde(va)
        all_fdes[s] = e
    raw_blob = X.BINARY.read_bytes()
    lines = ["start\tend\tsize\tvisited_insns\tbody_sha256"]
    for s in sorted(all_fdes):
        e = all_fdes[s]
        off = image.offset(s)
        digest = hashlib.sha256(raw_blob[off : off + (e - s)]).hexdigest()
        cnt = sum(1 for va in visited if s <= va < e)
        lines.append(f"{s:#x}\t{e:#x}\t{e - s}\t{cnt}\t{digest}")
    return "\n".join(lines) + "\n"


def run_controls(image, base_rows):
    results = []
    raw_blob = X.BINARY.read_bytes()
    for name, va, patched in CONTROLS:
        orig = raw_blob[image.offset(va)]
        if orig == patched:
            raise X.EvidenceError(f"control {name} at {va:#x} is a no-op ({orig:#x})")
        try:
            mod_rows, _ = run_all(image, {va: patched})
            changed = sum(1 for a, b in zip(base_rows, mod_rows) if a != b)
            outcome = f"changed_rows={changed}"
        except Exception as exc:
            changed = len(base_rows)
            outcome = f"error={type(exc).__name__}:{exc}"
        if changed == 0:
            raise X.EvidenceError(f"control {name} at {va:#x} did not change any output row")
        results.append({
            "name": name,
            "va": f"{va:#x}",
            "original_byte": f"{orig:#04x}",
            "patched_byte": f"{patched:#04x}",
            "changed_rows": changed,
            "outcome": outcome,
        })
    return results


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()

    image = load_image()
    rows, visited = run_all(image)
    header = "name\taction_index\tr_be\ts_be\tv\tnonce\tvault_address\tis_frontend\texpires_after\tjson"
    vectors_text = "\n".join([header] + rows) + "\n"
    fdes_text = build_fdes(image, visited)

    vectors_path = HERE / "vectors.tsv"
    fdes_path = HERE / "fdes.tsv"
    controls_path = HERE / "controls.json"

    if args.write:
        vectors_path.write_text(vectors_text)
        fdes_path.write_text(fdes_text)
        ctrl = run_controls(image, rows)
        controls_path.write_text(json.dumps(ctrl, indent=2) + "\n")
        print(f"Wrote {len(rows)} vectors, {len(fdes_text.splitlines()) - 1} FDEs, {len(ctrl)} controls")
        return

    if vectors_path.read_text() != vectors_text:
        raise SystemExit("vectors.tsv mismatch")
    if fdes_path.read_text() != fdes_text:
        raise SystemExit("fdes.tsv mismatch")
    if args.self_test:
        ctrl = run_controls(image, rows)
        if json.loads(controls_path.read_text()) != ctrl:
            raise SystemExit("controls.json mismatch")
        print(f"PASS: {len(rows)} vectors, {len(fdes_text.splitlines()) - 1} FDEs, {len(ctrl)}/{len(ctrl)} controls verified")
    else:
        print(f"PASS: {len(rows)} vectors, {len(fdes_text.splitlines()) - 1} FDEs verified")


if __name__ == "__main__":
    main()
