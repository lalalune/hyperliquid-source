"""RE-001 #3925. Follow the #115 subaccount append and cleanup paths offline."""
import argparse
import csv
import collections
import hashlib
import importlib.util
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import foundation_lsda_call_site as lsda
import x86_115 as x

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x366A620, 0x366AC91
TESTS = ROOT / "src/vaults/tests"
FIXTURE = TESTS / "creation_append_115.tsv"
OUT, TRACKER, MASTER, TIME, NAME, INPUT, ENTRY, BUCKET, REVERSE, ROWS, OLD = (
    x.HEAP_BASE + i * 256 for i in (0, 1, 2, 3, 4, 5, 6, 7, 8, 320, 352)
)
EXCEPTION = 0x110011
PADS = {0x366A67B: 0x366AC5F, 0x366A6E6: 0x366AC5F, 0x366A781: 0x366AC5F,
        0x366A78F: 0x366AC5F, 0x366A988: 0x366AC5D, 0x366AA79: 0x366AC71,
        0x366AA94: 0x366AC71, 0x366AA9E: 0x366AC71, 0x366AAB3: 0x366AC71,
        0x366AAD9: 0x366AC40, 0x366AC1A: 0x366AC5F, 0x366AC38: 0x366AC71}


def check(condition, message):
    if not condition:
        raise ValueError(message)


def packet(name):
    spec = importlib.util.spec_from_file_location(name, HERE.parent / name / "verify.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


derive = packet("RE-001-node115-vaults-behavior-subaccount")



def bindings(image):
    check(image.exact_fde(START) == (START, END), "creation extent")
    check(image.exact_fde(0x285C7E0)[1] == 0x285D19B, "caller")
    caller, = x.decode_range(image, 0x285CBB8, 0x285CBBE)
    check(caller.op == "calli" and caller.a[4] == 0x64E6A48, "caller slot")
    print("0x285cbb8 -> [0x64e6a48] -> 0x366a620")
    rows = x.decode_range(image, START, END)
    calls = {r.va: r.target if r.op == "call" else r.a[4]
             for r in rows if r.op in ("call", "calli")}
    check(calls == {
        0x366A67B: 0x4716880, 0x366A6E6: 0x64E6A40, 0x366A781: 0x4717440,
        0x366A78F: 0x3ED25B0, 0x366A83D: 0x64DF4A0, 0x366A8B1: 0x64DF4A0,
        0x366A988: 0x366B350, 0x366AA79: 0x47159B0, 0x366AA94: 0x47177C0,
        0x366AA9E: 0x4717BC0, 0x366AAB3: 0x64DF710, 0x366AAD9: 0x64E6088,
        0x366AC1A: 0x64DF9F0, 0x366AC38: 0x64DF730, 0x366AC55: 0x64DF4A0,
        0x366AC83: 0x64DF4A0, 0x366AC8C: 0x63F0A50}, calls)
    slots = {0x64E6A48: START, 0x64E6A40: 0x366ACA0, 0x64DF4A0: 0x635DE30,
             0x64DF710: 0x141E750, 0x64E6088: 0x43BBB80, 0x64DF9F0: 0x5C87D50,
             0x64DF730: 0x1680E60, 0x64DF480: 0x6355830, 0x64DF588: 0x635A7A0}
    for slot, dest in slots.items():
        check(image.relative()[slot] == dest, hex(slot))
        image.exact_fde(dest)
    for target in set(calls.values()) - slots.keys() - {0x63F0A50}:
        image.exact_fde(target)
    # Resolve dynamic imports by symbol as well as the PLT jump for resume.
    rel = subprocess.check_output(["readelf", "-rW", x.BINARY], text=True)
    for slot, typ, symbol in [(0x64DF9F8, "GLOB_DAT", "bcmp@GLIBC_2.2.5"),
                              (0x64DF508, "GLOB_DAT", "memcpy@GLIBC_2.14"),
                              (0x64EE178, "JUMP_SLOT", "_Unwind_Resume@GCC_3.0")]:
        line, = [line for line in rel.splitlines() if line.startswith(f"{slot:016x} ")]
        check(typ in line and symbol in line, line)
    at = image.offset(0x63F0A50)
    check(image.blob[at:at+6] == b"\xff\x25" + struct.pack("<i", 0x64EE178-0x63F0A56), "resume PLT")
    check(image.location(0x6468AA8, image.relative()) == ("l1/src/sub_account.rs", 75, 13),
          "assertion Location")
    at = image.offset(0x79D1F1)
    check(image.blob[at:at+85] ==
          b"assertion failed: self.sub_account_to_master.insert(sub_account_user, user).is_none()",
          "insertion diagnostic")

    def section(name):
        s = image.named[name]
        return image.blob[s["offset"]:s["offset"]+s["size"]], s["address"]

    _, fdes = lsda.walk_eh_frame(*section(".eh_frame"))
    fde, = [f for f in fdes if f["entry"] == START]
    table, base = section(".gcc_except_table")
    pads = {}
    for c in lsda.decode_lsda(table, fde["lsda"]["value"], base)["call_sites"]:
        lo = START + c["start_offset"]
        pad = int(c["landing_pad"] or "0", 0)
        if pad:
            for site in calls:
                if lo <= site < lo + c["byte_length"]:
                    pads[site] = START + pad
    check(pads == PADS, pads)
    for site, dest in calls.items():
        print(f"{site:#x} -> {dest:#x} resolves {slots.get(dest, dest):#x} pad {pads.get(site, 0):#x}")
    return {r.va for r in rows}


class Resumed(Exception):
    pass


class Create(derive.DeriveAddressRig):
    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        # Interpret both the creation and derivation lookups, including singleton keys.
        del self.calls[0x4716880]
        del self.slots[0x4716880]
        self.calls.update({0x4717440: self.hash_key, 0x3ED25B0: self.find_reverse,
                           0x3ECE840: self.insert_reverse, 0x3EE6C20: self.find_master,
                           0x3EC6A20: self.insert_master, 0x63F0A50: self.resume})
        self.memory.statics[0x64DF9F8] = 0xDEADBC
        self.slots.update({0x141CC40: self.lower, 0xDEADBC: self.bcmp,
                           0x5C87D50: self.once,
                           0x635A7A0: self._realloc})
        self.real = derive.AllBut(self.calls.keys() | self.slots.keys())

    hash_key = derive.SubAccountLookupRig._hash_user
    find_reverse = derive.SubAccountLookupRig._indexmap_find
    force_oob_idx = False

    def once(self, m):
        check(m.regs[x.RDI] == 0x64F01D8, "Once state")
        m.memory.statics[0x64F01D8] = 0

    def bcmp(self, m):
        a, b, count = (m.regs[r] for r in (x.RDI, x.RSI, x.RDX))
        m.regs[x.RAX] = int(m.memory.bytes_at(a, count) != m.memory.bytes_at(b, count))

    def lower(self, m):
        out, data, n = (m.regs[r] for r in (x.RDI, x.RSI, x.RDX))
        value = m.memory.bytes_at(data, n).decode().lower().encode()
        ptr = self._alloc(len(value))
        m.memory.put_bytes(ptr, value)
        m.memory.put_bytes(out, struct.pack("<QQQ", len(value), ptr, len(value)))
        m.regs[x.RAX] = out

    def _sdallocx(self, m):
        ptr, size, flags = (m.regs[r] for r in (x.RDI, x.RSI, x.RDX))
        if ptr == INPUT or ptr == self.clone:
            check(flags == 0, "release flags")
            self.drops.append((ptr, size))

    def insert_reverse(self, m):
        out, table, h, key, value = (m.regs[r] for r in (x.RDI, x.RSI, x.RDX, x.RCX, x.R8))
        check(table == TRACKER+72 and m.memory.bytes_at(key, 20) == self.child and
              m.memory.bytes_at(value, 20) == self.owner, "reverse arguments")
        check(h == derive.det_hash(3, 4, self.child), "reverse hash")
        self.events.append("reverse")
        m.memory.put_bytes(REVERSE, struct.pack("<Q", h) + self.child + self.owner)
        m.memory.write(table+16, 8, 1)
        m.memory.write(out+8, 1, int(self.inject == 0x366AC38))
        m.regs[x.RAX] = out

    def find_master(self, m):
        table, h, desc = (m.regs[r] for r in (x.RDI, x.RSI, x.RDX))
        key = m.memory.read(desc, 8)
        check(table == TRACKER+24 and m.memory.bytes_at(key, 20) == self.owner and
              h == derive.det_hash(1, 2, self.owner), "master probe")
        m.regs[x.RAX] = BUCKET if self.present else 0

    def insert_master(self, m):
        out, table, core, h, key, vec = (m.regs[r] for r in (x.RDI, x.RSI, x.RDX, x.RCX, x.R8, x.R9))
        check((table, core, h) == (TRACKER+24, TRACKER, derive.det_hash(1, 2, self.owner))
              and m.memory.bytes_at(key, 20) == self.owner, "vacant master")
        check(m.memory.bytes_at(vec, 24) == struct.pack("<QQQ", 0, 8, 0), "empty Vec")
        self.events.append("vacant")
        m.memory.copy(ENTRY, vec, 24)
        m.memory.put_bytes(ENTRY+24, struct.pack("<Q", h) + self.owner)
        m.memory.write(TRACKER+16, 8, 1)
        m.memory.put_bytes(out, struct.pack("<QQ", TRACKER, BUCKET))
        m.regs[x.RAX] = out

    def resume(self, m):
        check(m.regs[x.RDI] == EXCEPTION, "resume argument")
        raise Resumed

    def step(self, row):
        if row.va == 0x366A6EC and self.failure:
            # Exercise propagation only. No failure observed from the actual derivation.
            self.memory.put_bytes(self.regs[x.RSP]+0x30, self.failure)
        if row.va == self.inject:
            self.regs[x.RAX] = EXCEPTION
            return PADS[row.va]
        if row.va == 0x366AAB3:
            self.events.append("clone")
        elif row.va == 0x366AAB9:
            self.clone = self.memory.read(self.regs[x.RSP]+0x38, 8)
        elif row.va == 0x366AAD6:
            self.events.append("grow")
        elif row.va == 0x366AB27:
            self.events.append("publish")
            self.check_row()
        return super().step(row)

    def check_row(self):
        m = self.memory
        ptr = m.read(ENTRY+8, 8)
        check(m.read(ENTRY+16, 8) == self.n, "premature length")
        check(m.bytes_at(ptr, 64*self.n) == self.before, "old rows changed")
        check(self.clone != INPUT and self.alloc_sizes[self.clone] == len(self.raw) and
              m.bytes_at(self.clone, len(self.raw)) == self.raw, "label clone")
        expected = struct.pack("<QQQ", len(self.raw), self.clone, len(self.raw)) + self.child + self.owner
        check(m.bytes_at(ptr+64*self.n, 64) == expected, "appended row")

    def case(self, row, volume, label, full, collision, inject=None, failure=None):
        self.failure = failure
        self.events, self.drops, self.clone = [], [], None
        self.inject = inject
        self.owner, self.child = (bytes.fromhex(row[k]) for k in ("master", "derived"))
        self.present = int(row["present"])
        self.n = n = int(row["existing_count"])
        self.raw = raw = label.encode()
        cap = len(raw)+17 if raw else 0
        capacity = n if full else n+1
        check(self.present or capacity == 0, "missing vector with capacity")
        m = self.memory
        m.reset(derive.DERIVE_ARENA)
        self.alloc_ptr, self.alloc_sizes = derive.DERIVE_ALLOC_BASE, {ROWS: 64*capacity}
        m.statics[0x64F01D8] = int(inject == 0x366AC1A or collision == 2)
        m.put_bytes(MASTER, self.owner)
        year, day, secs, nanos = (int(row[k]) for k in ("year", "ordinal", "secs", "nanos"))
        m.put_bytes(TIME, struct.pack("<III", (year << 13) | (day << 4), secs, nanos))
        m.put_bytes(NAME, struct.pack("<QQQ", cap, INPUT if cap else 1, len(raw)))
        m.put_bytes(INPUT, raw)
        self.input_descriptor = m.bytes_at(NAME, 24)
        m.put_bytes(TRACKER, struct.pack("<QQQ", 1, ENTRY, self.present))
        m.put_bytes(TRACKER+56, struct.pack("<QQ", 1, 2))
        reverse_count = 2 if inject in (0x366A781, 0x366A78F) else int(collision)
        m.put_bytes(TRACKER+72, struct.pack("<QQQ", 2, REVERSE, reverse_count))
        m.put_bytes(TRACKER+128, struct.pack("<QQ", 3, 4))
        if collision:
            if collision == 2:
                m.put_bytes(REVERSE, bytes(48))
            h = derive.det_hash(3, 4, self.child)
            m.put_bytes(REVERSE+48*(collision-1), struct.pack("<Q", h) + self.child + bytes([171])*20)
        m.write(BUCKET-8, 8, 0)
        if self.present:
            m.put_bytes(ENTRY, struct.pack("<QQQ", capacity, ROWS if capacity else 8, n))
            m.put_bytes(ENTRY+32, self.owner)
        for i in range(n):
            old = f"old{i}".encode()
            ptr = OLD + i*16
            m.put_bytes(ptr, old)
            m.put_bytes(ROWS+i*64, struct.pack("<QQQ", len(old), ptr, len(old))
                        + bytes([i])*20 + self.owner)
        self.before = m.bytes_at(ROWS, n*64)
        snapshot = m.bytes_at(TRACKER, 144), m.bytes_at(ENTRY, 56), m.bytes_at(REVERSE, 96)
        try:
            ret = self.run(START, {x.RDI: OUT, x.RSI: TRACKER, x.RDX: MASTER,
                                   x.RCX: NAME, x.R8: volume, x.R9: TIME})
            check(ret == OUT and inject is None, "normal return")
        except Resumed:
            check(inject is not None, "unexpected resume")
            expected = [(self.clone, len(raw))] if inject == 0x366AAD9 else []
            if cap:
                expected.append((INPUT, cap))
            check(self.drops == expected and "publish" not in self.events, "cleanup")
            check(m.read(ENTRY+16, 8) == n and m.bytes_at(ROWS, n*64) == self.before,
                  "rows changed on unwind")
            if inject in (0x366AA94, 0x366AA9E, 0x366AAB3, 0x366AAD9):
                check(m.read(TRACKER+88, 8) == 1 and
                      m.bytes_at(REVERSE+8, 40) == self.child + self.owner, "reverse rollback")
            print(f"unwind {inject:#x} -> {PADS[inject]:#x}", self.events,
                  "release sizes", [size for _, size in self.drops])
            return
        if failure:
            check(m.bytes_at(OUT, 112) == failure, "residual copy")
        tag = m.read(OUT, 2)
        if tag == 0x1A2:
            expected = ["reverse"] + ([] if self.present else ["vacant"]) + ["clone"]
            if full:
                expected.append("grow")
            check(self.events == expected + ["publish"] and not self.drops, "publication order")
            check(m.read(ENTRY+16, 8) == n+1 and m.read(ENTRY, 8) ==
                  (max(4, 2*n) if full else capacity), "vector length or growth")
            check(m.bytes_at(OUT+8, 64) == self.input_descriptor + self.child + self.owner, "returned row")
            check(m.bytes_at(INPUT, len(raw)) == raw, "returned label")
            check(m.bytes_at(REVERSE+8, 40) == self.child + self.owner, "reverse row")
        else:
            check(not self.events and self.drops == ([(INPUT, cap)] if cap else []), "error release")
            check(snapshot == (m.bytes_at(TRACKER, 144), m.bytes_at(ENTRY, 56), m.bytes_at(REVERSE, 96))
                  and m.bytes_at(ROWS, n*64) == self.before, "mutation on rejection")
            if tag == 0xE7:
                check(m.bytes_at(OUT+2, 20) == self.child, "collision payload")
        return tag


def traces(image):
    with (TESTS / "sub_account_derive_address_115.tsv").open() as f:
        rows = list(csv.DictReader(f, delimiter="\t"))
    rig = Create(image)
    body = bindings(image)
    lines = []
    for idx, row in enumerate(rows[:8]):
        for full in ([True, False] if idx else [True]):
            for label in ("fresh", "β"*8, "OLD0", "old9", "", "a"*17, "a"*100, "a"*101):
                tag = rig.case(row, 10**12, label, full, False)
                lines.append(f"{idx}\t{int(full)}\t1000000000000\t0\t{label}\t{tag:x}")
        for volume, collision, label in [(9999999, 0, "test"), (10**7, 0, "test"),
                                         (10**12, 1, "test"), (9999999, 0, ""), (10**12, 2, "")]:
            tag = rig.case(row, volume, label, True, collision)
            lines.append(f"{idx}\t1\t{volume}\t{collision}\t{label}\t{tag:x}")
    print("normal returns reached", len(rig.seen & body), "of", len(body), "creation PCs")
    for label in ("", "test"):
        check(rig.case(rows[1], 10**7, label, True, False, failure=bytes(range(112))) == 256,
              "synthetic residual")
    print("two synthetic 112-byte derivation errors propagated in full")
    for site in PADS:
        rig.case(rows[3], 10**7, "alpha", True, False, site)
    rig.case(rows[3], 10**7, "", True, False, 0x366A988)
    print("normal cases", len(lines), "covered", len(body & rig.seen), "of", len(body),
          "creation instructions. Unseen", [hex(pc) for pc in sorted(body-rig.seen)])
    check(body-rig.seen == {0x366AC3E}, "trace drift")
    print("outcome counts", dict(collections.Counter(line.split("\t")[-1] for line in lines)))
    return "\n".join(lines)+"\n", rows


def controls(image, row):
    for addr, old, new, fault, message in [
        (0x366AA75, 0x48, 0x40, None, "reverse arguments"),
        (0x366AAF1, 6, 5, None, "old rows changed"),
        (0x366AB0C, 24, 25, None, "appended row"),
        (0x366AB13, 40, 41, None, "appended row"),
        (0x366AB1C, 44, 43, None, "appended row"),
        (0x366AB23, 60, 59, None, "appended row"),
        (0x366AB2A, 16, 8, None, "vector length or growth"),
        (0x366AB51, 56, 55, None, "returned row"),
        (0x366AC49, 0x74, 0x75, 0x366AAD9, "cleanup"),
        (0x366AC69, 0x74, 0x75, 0x366A67B, "cleanup"),
        (0x366AC77, 0x74, 0x75, 0x366A988, "cleanup"),
    ]:
        check(image.blob[image.offset(addr)] == old, hex(addr))
        try:
            Create(image, {addr: new}).case(row, 10**7, "alpha", True, False, fault)
        except ValueError as err:
            check(str(err) == message, (hex(addr), err))
            print(f"control {addr:#x} {old:#x}->{new:#x} rejected by {message}")
        else:
            raise ValueError("missed control " + hex(addr))


EXPECTED_OFFLINE_LOG_SHA256 = 'f3bae6675526b59ec1603a432d4aad6ec4b78329da15555c0db5c6bc2b07ba2d'

def offline_log_exact_mismatch(value):
    import hashlib
    return None if hashlib.sha256(value).hexdigest() == EXPECTED_OFFLINE_LOG_SHA256 else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log', 'rb').read()):
        raise AssertionError('offline.log exact mismatch')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    print(HERE.name, SHA, sys.version.split()[0])
    print(subprocess.check_output(["readelf", "--version"], text=True).splitlines()[0])
    image = x.load_image(expected=SHA)
    table, rows = traces(image)
    controls(image, rows[3])
    if args.write:
        FIXTURE.write_text(table)
    check(FIXTURE.read_text() == table, "target vector drift")
    print("fixture SHA-256", hashlib.sha256(table.encode()).hexdigest())
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
    cmd = ["cargo", "+1.95.0", "test", "--offline", "--locked", "--release",
           "--manifest-path", "src/vaults/Cargo.toml", "--test", "creation_append_115"]
    print(" ".join(cmd), "(two fresh target directories)")
    for _ in range(2):
        with tempfile.TemporaryDirectory() as dest:
            subprocess.run(cmd + ["--target-dir", dest], cwd=ROOT, check=True)


if __name__ == "__main__":
    main()
