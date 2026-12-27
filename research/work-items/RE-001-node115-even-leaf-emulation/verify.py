#!/usr/bin/env python3
"""RE-001: interpret four complete node #115 leaves and freeze rows for their Rust crates.

Target: Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
The captured node is never executed. tools/x86_115.py interprets authenticated ELF bytes. The newline callback,
bcmp, TLS registration and panic slots are hooks whose own bodies are not claimed.

    python3 research/work-items/RE-001-node115-even-leaf-emulation/verify.py           # re-derive and compare
    python3 research/work-items/RE-001-node115-even-leaf-emulation/verify.py --write   # regenerate the rows
"""
import argparse
import hashlib
import itertools
import json
import struct
import sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115 as x  # noqa: E402

RESULT = PACKET / "verification.json"
SPANS, READY, LINES, HASH = 0x152E360, 0x154CD10, 0x1686BD0, 0x61DA8B0
BODIES = {SPANS: 0x152E3D2, READY: 0x154CE3B, LINES: 0x1686E46, HASH: 0x61DAA52}
BCMP_SLOT, REGISTER_SLOT, DESTROYED_SLOT, BORROW_SLOT = 0x64DF9F8, 0x64E0510, 0x64E09A8, 0x64E1090

OUT, ARGS, DATA, HEAP = (x.HEAP_BASE + n for n in (0x100, 0x200, 0x1000, 0x3000))
FS = x.HEAP_BASE + 0x2800       # thread pointer supplied to the fs: accesses
TLS = FS - 0x1180               # the body's constant offset
USED = 0x8000
BCMP, REGISTER, DESTROYED, BORROW, WRITE = (x.MARK_BASE + 16 * n for n in range(1, 6))
M64 = (1 << 64) - 1


def import_name(image, slot):
    index, = [sym for at, kind, _, sym in image.relocations() if at == slot and kind == 6]
    name, = struct.unpack_from("<I", image.blob, image.named[".dynsym"]["offset"] + 24 * index)
    start = image.named[".dynstr"]["offset"] + name
    return image.blob[start:image.blob.index(b"\0", start)].decode()


class Rig(x.Machine):
    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        self.memory.statics.update({BCMP_SLOT: BCMP, REGISTER_SLOT: REGISTER,
                                    DESTROYED_SLOT: DESTROYED, BORROW_SLOT: BORROW})
        self.slots = {BCMP: self.bcmp, REGISTER: self.register, DESTROYED: self.panic("destroyed"),
                      BORROW: self.panic("borrow"), WRITE: self.write_str}
        self.step_limit = 20000
        self.fs_rows = []
        for start, end in BODIES.items():
            at = start
            while at < end:
                at = self.row(at).next

    def row(self, va):
        """Decode and cache one instruction; an fs: access is its unprefixed form plus the thread pointer."""
        if va in self.cache:
            return self.cache[va]
        if self.read_code(va, 1)[0] != 0x64:
            row = x.decode(self.read_code, va)
        else:
            row = x.decode(self.read_code, va + 1)
            operands = [(*o[:4], o[4] + FS, False) if o and o[0] == "m" else o for o in (row.a, row.b)]
            if operands == [row.a, row.b] or row.op not in ("mov", "movzx"):
                raise x.EvidenceError("unexpected fs: form at %#x" % va)
            row = x.Insn(va, row.size + 1, row.op, *operands, row.width, row.cc)
            self.fs_rows.append(va)
        self.cache[va] = row
        return row

    @staticmethod
    def panic(name):
        def hook(_):
            raise x.Panicked(name)
        return hook

    def bcmp(self, m):
        left, right, count = (m.regs[r] for r in (x.RDI, x.RSI, x.RDX))
        self.compares += 1
        m.regs[x.RAX] = int(m.memory.bytes_at(left, count) != m.memory.bytes_at(right, count))

    def register(self, m):
        if m.regs[x.RDI] != TLS:
            raise x.Halt("unexpected TLS registration")
        self.registered += 1

    def write_str(self, m):
        source, count = m.regs[x.RSI], m.regs[x.RDX]
        if m.regs[x.RDI] != DATA:
            raise x.Halt("unexpected writer")
        flag = m.memory.read(ARGS + 0x40, 1)
        if HEAP <= source < HEAP + 0x1000:
            self.events.append("%d:%d@%d" % (source - self.base, count, flag))
        elif m.memory.bytes_at(source, count) == b"    ":
            self.events.append("i@%d" % flag)
        else:
            raise x.Halt("unexpected literal")
        status = 0
        if len(self.events) - 1 == self.act[0]:
            status = self.act[1]
            if self.act[2] is not None:
                m.memory.write(ARGS + 0x40, 1, self.act[2])
        m.regs[x.RAX] = 0x5A5A5A00 | status     # only AL is a bool


def lcg(seed):
    while True:
        seed = (seed * 6364136223846793005 + 1) & M64
        yield seed


def span_rows(rig):
    edge = [0, 1, 2, 3, 7, 1 << 63, M64 - 1, M64]
    cases = [(c, 0x1000, h, n) for c in edge for h in edge for n in edge]
    words = lcg(SPANS)
    for _ in range(400):
        c = next(words) >> 40
        cases.append((c, next(words), (next(words) >> 8) % (2 * c + 2), (next(words) >> 8) % (c + 2)))
    for case in cases:
        rig.memory.reset(USED)
        for at, word in enumerate(case):
            rig.memory.write(ARGS + 8 * at, 8, word)
        if rig.run(SPANS, {x.RDI: OUT, x.RSI: ARGS}) != OUT:
            raise x.Halt("unexpected return pointer")
        yield "\t".join(str(v) for v in (*case, *(rig.memory.read(OUT + 8 * at, 8) for at in range(4))))


def hash_rows(rig):
    data = bytes(byte >> 24 & 0xFF for byte in itertools.islice(lcg(HASH), 128))
    for seed in (0, 1, 0x9E3779B1, 0xFFFFFFFF):
        for length in (0, 1, 999, M64):
            rig.memory.reset(USED)
            yield "null\t%d\t%d\t%d" % (length, seed, rig.run(HASH, {x.RDI: 0, x.RSI: length, x.RDX: seed}))
        for align in (0, 1, 3):
            for length in range(81):
                rig.memory.reset(USED)
                rig.memory.put_bytes(HEAP, data)
                value = rig.run(HASH, {x.RDI: HEAP + align, x.RSI: length, x.RDX: seed | 0xA5A5A5A5 << 32})
                yield "%d\t%d\t%d\t%d" % (align, length, seed, value)


def lines(rig, data, align, flag, act):
    rig.memory.reset(USED)
    rig.events, rig.act, rig.base = [], act, HEAP + align
    memory = rig.memory
    memory.put_bytes(rig.base, data)
    for at, word in enumerate((DATA, ARGS + 0x80, ARGS + 0x40)):
        memory.write(ARGS + 8 * at, 8, word)
    memory.write(ARGS + 0x98, 8, WRITE)
    memory.write(ARGS + 0x40, 1, flag)
    status = rig.run(LINES, {x.RDI: ARGS, x.RSI: rig.base, x.RDX: len(data)}) & 0xFF
    return status, memory.read(ARGS + 0x40, 1), rig.events


def line_rows(rig):
    def emit(data, align, flag, act):
        status, after, events = lines(rig, data, align, flag, act)
        action = "-" if act[0] < 0 else "%d:%d:%s" % (act[0], act[1], "-" if act[2] is None else act[2])
        return len(events), "\t".join((data.hex() or "-", str(align), str(flag), action, str(status), str(after),
                                       " ".join(events) or "-"))
    quiet = (-1, 0, None)
    for size in range(6):
        for text in itertools.product(b"a\n", repeat=size):
            for flag in (0, 1, 255):
                calls, row = emit(bytes(text), 0, flag, quiet)
                yield row
                for at in range(calls if flag < 2 else 0):
                    for status, edit in ((1, None), (7, 2), (0, 0), (0, 2)):
                        yield emit(bytes(text), 0, flag, (at, status, edit))[1]
    # High-bit, zero and near-newline bytes drive both scan paths at every alignment.
    filler = bytes((0x8A, 0x00, 0x0B, 0x09, 0xFF)[at % 5] for at in range(41))
    for size in (15, 16, 17, 24, 33, 41):
        for align in range(8):
            for at in (None, *range(size)):
                data = bytearray(filler[:size])
                if at is not None:
                    data[at] = 10
                yield emit(bytes(data), align, 1, quiet)[1]


KEY = (b"node115", 0xFFFFFFFE, 1 << 63)
VARIANTS = (KEY, (b"node115", 0xFFFFFFFE, (1 << 63) + 1), (b"node115", 0x7FFFFFFE, 1 << 63),
            (b"node11", 0xFFFFFFFE, 1 << 63), (b"mode115", 0xFFFFFFFE, 1 << 63), (b"node114", 0xFFFFFFFE, 1 << 63))


def ready(rig, enabled, counter, key, rows, state=1):
    rig.memory.reset(USED)
    rig.compares = rig.registered = 0
    memory, free = rig.memory, DATA

    def record(at, entry):
        nonlocal free
        memory.put_bytes(free, entry[0])
        for offset, size, value in ((0, 8, free), (8, 8, len(entry[0])), (16, 4, entry[1]), (24, 8, entry[2])):
            memory.write(at + offset, size, value)
        free += len(entry[0]) + 1
    record(ARGS, key)
    memory.write(ARGS + 0x20, 1, enabled)
    for at, entry in enumerate(rows):
        record(HEAP + 56 * at, entry)
    memory.write(FS, 8, FS)
    for offset, size, value in ((0, 8, counter), (0x10, 8, HEAP), (0x18, 8, len(rows)), (0x20, 1, state)):
        memory.write(TLS + offset, size, value)
    try:
        outcome = "found" if rig.run(READY, {x.RDI: ARGS}) & 0xFF else "absent"
    except x.Panicked as stop:
        outcome = stop.args[0]
    if memory.read(TLS, 8) != counter:
        raise x.Halt("borrow counter not restored")
    return outcome


def ready_rows(rig):
    def text(entry):
        return "%s:%d:%d" % (entry[0].hex() or "-", entry[1], entry[2])

    def emit(enabled, counter, key, rows):
        return "\t".join((str(enabled), str(counter), text(key), " ".join(map(text, rows)) or "-",
                          ready(rig, enabled, counter, key, rows)))
    for size in range(4):
        for rows in itertools.product(VARIANTS, repeat=size):
            yield emit(1, 0, KEY, rows)
    for enabled in (0, 1, 2, 255):
        for counter in (1, (1 << 63) - 2, (1 << 63) - 1, 1 << 63, M64):
            for rows in ((), (KEY,), VARIANTS[1:]):
                yield emit(enabled, counter, KEY, rows)
    empty = (b"", 0, 0)
    for rows in ((empty,), ((b"", 1, 0), empty), ((b"", 1, 0), (b"", 0, 1), (b"a", 0, 0))):
        yield emit(1, 0, empty, rows)


CRATES = {
    "src/node115-two-span-projection": (span_rows, "c\tb\th\tn\tout0\tout1\tout2\tout3"),
    "src/node115-buffer-hash32": (hash_rows, "align\tlength\tseed\thash"),
    "src/node115-newline-requests": (line_rows, "input\talign\tflag\taction\tstatus\tflag_after\tevents"),
    "src/node115-ready-identity": (ready_rows, "enabled\tcounter\tkey\trows\toutcome"),
}
CONTROLS = (  # (address, original byte, replacement, rows expected to change)
    (0x152E37A, 0x43, 0x42, span_rows),    # wrap when position >= capacity, inverted
    (0x152E38B, 0x77, 0x73, None),         # split on equality: the second span is then empty either way
    (0x152E3A8, 0x04, 0x03, span_rows),    # 80-byte stride
    (0x61DA90D, 0x0D, 0x0C, hash_rows),    # first lane rotation
    (0x61DA967, 0xC2, 0xC3, hash_rows),    # merge rotation operand
    (0x61DA9DA, 0x03, 0x02, hash_rows),    # tail byte count
    (0x1686C34, 0x0A, 0x0B, line_rows),    # trailing-newline test that sets the flag
    (0x1686CD3, 0x0A, 0x0B, line_rows),    # short newline scan
    (0x1686E03, 0x04, 0x03, line_rows),    # indent length
    (0x154CDE5, 0x75, 0x74, ready_rows),   # word comparison
    (0x154CDDE, 0x75, 0x74, ready_rows),   # token comparison
    (0x154CD89, 0x83, 0x87, ready_rows),   # borrow-counter limit
)


def control(image, address, original, replacement, expected):
    if image.blob[image.offset(address)] != original:
        raise x.EvidenceError("control byte moved: %#x is %#x" % (address, image.blob[image.offset(address)]))
    start = max(body for body in BODIES if body <= address)
    crate, = [name for name, (family, _) in CRATES.items()
              if family is {SPANS: span_rows, READY: ready_rows, LINES: line_rows, HASH: hash_rows}[start]]
    changed, halted = 0, False
    try:
        for want, got in zip(expected[crate], CRATES[crate][0](Rig(image, {address: replacement}))):
            changed += want != got
    except (x.Halt, x.EvidenceError):
        halted = True
    return changed, halted


def rows_path(crate):
    return ROOT / crate / "tests/target_emulation.tsv"


EXPECTED_OFFLINE_LOG_EXACT = ['$ python3 research/work-items/RE-001-node115-even-leaf-emulation/verify.py', 'src/node115-two-span-projection: 912 rows', 'src/node115-buffer-hash32: 988 rows', 'src/node115-newline-requests: 3717 rows', 'src/node115-ready-identity: 322 rows', '0x152e360: 37/37 instructions interpreted', '0x154cd10: 79/80 instructions interpreted', '0x1686bd0: 159/173 instructions interpreted', '0x61da8b0: 110/110 instructions interpreted', 'controls: 12', '', '$ python3 -m unittest -v tests/test_node115_even_leaf_emulation.py', 'test_rows_rederive_from_target (tests.test_node115_even_leaf_emulation.EvenLeafEmulation.test_rows_rederive_from_target) ... ok', 'test_sources_match_and_wrong_sources_fail (tests.test_node115_even_leaf_emulation.EvenLeafEmulation.test_sources_match_and_wrong_sources_fail) ... ok', '', '----------------------------------------------------------------------', 'Ran 2 tests in 10.358s', '', 'OK', '', '$ cargo +1.95.0 test --offline --locked --manifest-path src/node115-two-span-projection/Cargo.toml', 'test head_normalization_single_subtraction_and_wrapping_stride ... ok', 'test zero_count_and_exact_split_seam ... ok', 'test spans_match_target_rows ... ok', 'test static_target_relation_boundary_vectors ... ok', 'test matches_the_branch_relation_for_u64_inputs ... ok', '', '$ cargo +1.95.0 test --offline --locked --release --manifest-path src/node115-two-span-projection/Cargo.toml', 'test head_normalization_single_subtraction_and_wrapping_stride ... ok', 'test zero_count_and_exact_split_seam ... ok', 'test spans_match_target_rows ... ok', 'test static_target_relation_boundary_vectors ... ok', 'test matches_the_branch_relation_for_u64_inputs ... ok', '', '$ cargo +1.95.0 test --offline --locked --manifest-path src/node115-buffer-hash32/Cargo.toml', 'test hashes_match_target_rows ... ok', 'test sixteen_byte_stripe_loop_unaligned_and_tail_boundaries ... ok', 'test matches_known_xxh32_reference_vectors_and_null_pointer_contract ... ok', '', '$ cargo +1.95.0 test --offline --locked --release --manifest-path src/node115-buffer-hash32/Cargo.toml', 'test hashes_match_target_rows ... ok', 'test matches_known_xxh32_reference_vectors_and_null_pointer_contract ... ok', 'test sixteen_byte_stripe_loop_unaligned_and_tail_boundaries ... ok', '', '$ cargo +1.95.0 test --offline --locked --manifest-path src/node115-newline-requests/Cargo.toml', 'test requests_status_and_flag_match_target_rows ... ok', 'test normalizes_nonzero_callback_error_to_one_and_stops_immediately ... ok', 'test emits_four_space_indent_only_when_flag_nonzero_and_updates_flag_per_line ... ok', '', '$ cargo +1.95.0 test --offline --locked --release --manifest-path src/node115-newline-requests/Cargo.toml', 'test requests_status_and_flag_match_target_rows ... ok', 'test emits_four_space_indent_only_when_flag_nonzero_and_updates_flag_per_line ... ok', 'test normalizes_nonzero_callback_error_to_one_and_stops_immediately ... ok', '', '$ cargo +1.95.0 test --offline --locked --manifest-path src/node115-ready-identity/Cargo.toml', 'test scan_matches_target_rows ... ok', 'test disabled_gate_short_circuits_and_counter_limit_refuses ... ok', 'test requires_exact_token_word_length_and_byte_match ... ok', '', '$ cargo +1.95.0 test --offline --locked --release --manifest-path src/node115-ready-identity/Cargo.toml', 'test scan_matches_target_rows ... ok', 'test disabled_gate_short_circuits_and_counter_limit_refuses ... ok', 'test requires_exact_token_word_length_and_byte_match ... ok']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    write = parser.parse_args().write
    image = x.load_image()
    for start, end in BODIES.items():
        if image.exact_fde(start) != (start, end):
            raise x.EvidenceError("FDE moved: %#x" % start)
    if import_name(image, BCMP_SLOT) != "bcmp":
        raise x.EvidenceError("bcmp slot moved")
    rig = Rig(image)
    rows = {crate: list(family(rig)) for crate, (family, _) in CRATES.items()}
    tls = {"uninitialized": ready(rig, 1, 0, KEY, (KEY,), 0), "registrations": rig.registered,
           "destroyed": ready(rig, 1, 0, KEY, (KEY,), 2)}
    if tls != {"uninitialized": "found", "registrations": 1, "destroyed": "destroyed"}:
        raise x.EvidenceError("TLS states changed: %s" % tls)
    controls = []
    for address, original, replacement, family in CONTROLS:
        changed, halted = control(image, address, original, replacement, rows)
        if bool(changed or halted) != (family is not None):
            raise x.EvidenceError("control %#x: changed=%d halted=%s" % (address, changed, halted))
        controls.append({"va": hex(address), "from": original, "to": replacement, "rows_changed": changed,
                         "halted": halted})
    bodies = {}
    for start, end in BODIES.items():
        listing = [va for va in sorted(rig.cache) if start <= va < end]
        offset = image.offset(start)
        bodies[hex(start)] = {
            "end": hex(end), "sha256": hashlib.sha256(image.blob[offset:offset + end - start]).hexdigest(),
            "instructions": len(listing), "interpreted": sum(va in rig.seen for va in listing),
            "not_interpreted": [hex(va) for va in listing if va not in rig.seen]}
    files = {crate: CRATES[crate][1] + "\n" + "\n".join(lines) + "\n" for crate, lines in rows.items()}
    result = {"target_sha256": x.SHA256, "bodies": bodies, "fs_accesses": [hex(va) for va in rig.fs_rows],
              "tls_states": tls, "controls": controls,
              "rows": {crate: {"count": len(rows[crate]), "sha256": hashlib.sha256(text.encode()).hexdigest()}
                       for crate, text in files.items()}}
    text = json.dumps(result, indent=1) + "\n"
    if write:
        for crate, content in files.items():
            rows_path(crate).write_text(content)
        RESULT.write_text(text)
    else:
        for crate, content in files.items():
            if rows_path(crate).read_text() != content:
                raise x.EvidenceError("stored rows differ: %s" % crate)
        if RESULT.read_text() != text:
            raise x.EvidenceError("stored result differs")
    for crate, lines_ in rows.items():
        print("%s: %d rows" % (crate, len(lines_)))
    for start, body in bodies.items():
        print("%s: %d/%d instructions interpreted" % (start, body["interpreted"], body["instructions"]))
    print("controls: %d" % len(controls))


if __name__ == "__main__":
    main()
