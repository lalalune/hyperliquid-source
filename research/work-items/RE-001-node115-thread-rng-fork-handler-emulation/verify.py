#!/usr/bin/env python3
"""RE-001: interpret the #115 thread_rng fork handler 0x5bb99b0, its registration 0x5bb9650/0x5bb96c0,
the TLS destructor 0x5bb9630 and the standalone getter 0x5bb9730.

Target: Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
The captured node is never executed; tools/x86_115.py interprets the authenticated bytes. This reuses the
rig of RE-001-node115-thread-rng-init-emulation and maps the .bss fork counter 0x64fff30 as writable
packet-local memory. Hooks stand in for pthread_atfork (0x63f09f0), the formatted panic 0x1680e80 and
the Option::unwrap panic 0x1680c10.

Default mode fails on any difference from rows.tsv or verification.json; --write regenerates both.
"""
import argparse
import hashlib
import importlib.util
import json
import struct
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
_spec = importlib.util.spec_from_file_location(
    "init_emulation", ROOT / "research/work-items/RE-001-node115-thread-rng-init-emulation/verify.py")
i = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(i)
t, r, x = i.t, i.r, i.x

HANDLER, HANDLER_END = 0x5BB99B0, 0x5BB99B9
CALL_MUT, CALL_MUT_END = 0x5BB9650, 0x5BB96BE
CALL_ONCE, CALL_ONCE_END = 0x5BB96C0, 0x5BB972E
DTOR, DTOR_END = 0x5BB9630, 0x5BB964B
GETTER, GETTER_END = 0x5BB9730, 0x5BB9781
GETTER_UD2 = 0x5BB977F
GETTER_FS = (0x5BB9731, 0x5BB973C, 0x5BB9756)
FORK = r.FORK_COUNTER                     # 0x64fff30, read by the draw window
ATFORK, ATFORK_SLOT = 0x63F09F0, 0x64EC1C0
ATFORK_PLT, ATFORK_GOT, DSO_HANDLE = 0x63F1B90, 0x64EEA18, 0x64EFA20
PANIC_FMT, UNWRAP_NONE = 0x1680E80, 0x1680C10
SLOTS = {ATFORK_SLOT: ATFORK, 0x64DF6B8: PANIC_FMT, 0x64DF830: UNWRAP_NONE, 0x64E02E0: 0x1688C00}
TEMPLATE = (0x43B1E1, b"\x26libc::pthread_atfork failed with code \xc0\x00")
LOCATIONS = {0x64BD740: ("rand-0.8.5/src/rngs/adapter/reseeding.rs", 327, 17),
             0x64BD6C8: ("library/std/src/sync/once.rs", 159, 50)}
FDES = ((DTOR, DTOR_END), (CALL_MUT, CALL_MUT_END), (CALL_ONCE, CALL_ONCE_END), (GETTER, GETTER_END),
        (HANDLER, HANDLER_END))
FLAG = x.HEAP_BASE + 0xA000               # the one-byte Option flag of the Once closure
FLAG_REF = x.HEAP_BASE + 0xA100           # the closure's captured &mut flag
MASK64 = t.MASK64


class ForkMemory(r.TraceMemory):
    """Trace memory plus eight writable bytes for the .bss fork counter."""

    def __init__(self, image):
        super().__init__(image)
        self.fork = bytearray(8)

    def locate(self, addr, count):
        if FORK <= addr and addr + count <= FORK + 8:
            return self.fork, addr - FORK
        return super().locate(addr, count)


class ForkRig(i.InitRig):
    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        memory = ForkMemory(image)
        memory.statics = self.memory.statics
        self.memory = memory
        for va in GETTER_FS:
            self.cache[va] = self.fs_row(va)
        self.memory.statics.update(SLOTS)
        self.real = self.real | {HANDLER}
        self.slots.update({ATFORK: self.atfork, PANIC_FMT: self.panic_fmt, UNWRAP_NONE: self.unwrap_none})

    def name(self, value):
        names = {HANDLER: "handler", FLAG: "FLAG", FLAG_REF: "FLAG_REF", TEMPLATE[0]: "tpl:43b1e1"}
        return names.get(value) or super().name(value)

    def step(self, row):
        if row.va == GETTER_UD2:
            raise t.End("ud2")
        if row.va == HANDLER:
            self.tls.append("handler(%d)" % self.memory.read(FORK, 8))
        return super().step(row)

    def atfork(self, m):
        m.tls.append("atfork(%s,%s,%s)" % tuple(m.name(m.regs[reg]) for reg in (x.RDI, x.RSI, x.RDX)))
        m.regs[x.RAX] = 0x5A5A5A5A00000000 | m.case["atfork"]

    def panic_fmt(self, m):
        args = m.regs[x.RSI]
        value = m.memory.read(m.memory.read(args, 8), 4)
        m.tls.append("panic_fmt(%s,arg=%d,fmt=%#x,loc=%#x)" % (m.name(m.regs[x.RDI]), value,
                                                               m.memory.read(args + 8, 8), m.regs[x.RDX]))
        raise x.Panicked("panic")

    def unwrap_none(self, m):
        m.tls.append("unwrap-none(loc=%#x)" % m.regs[x.RDI])
        raise x.Panicked("panic")


def make_case(name, **values):
    case = i.make_case(name)
    case.update({"atfork": 0, "flag": 1, "fork": 0, "state": 1, "strong": 1, "weak": 1})
    case.update(values)
    return case


def cases():
    rows = []
    for g in (0, 1, (1 << 63) - 1, MASK64):
        rows.append(("handler", make_case("handler-%d" % g, fork=g)))
    for kind in ("call_mut", "call_once"):
        rows.append((kind, make_case(kind + "-register")))
        rows.append((kind, make_case(kind + "-atfork-12", atfork=12)))
        rows.append((kind, make_case(kind + "-flag-taken", flag=0)))
    for state, strong, weak in ((1, 1, 1), (1, 2, 1), (1, 1, 2), (0, 1, 1), (2, 1, 1)):
        rows.append(("dtor", make_case("dtor-state%d-strong%d-weak%d" % (state, strong, weak),
                                       state=state, strong=strong, weak=weak)))
    for name, state, strong in (("getter-alive", 1, 1), ("getter-initial", 0, 1), ("getter-destroyed", 2, 1),
                                ("getter-strong-max", 1, MASK64)):
        rows.append(("getter", make_case(name, state=state, strong=strong)))
    return rows


ENTRIES = {"handler": HANDLER, "call_mut": CALL_MUT, "call_once": CALL_ONCE, "dtor": DTOR, "getter": GETTER}


def run(m, kind, case):
    slot = 0 if case["state"] == 0 else None
    t.prepare(m, case, strong=case["strong"], weak=case["weak"], state=case["state"], slot=slot)
    m.memory.fork[:] = case["fork"].to_bytes(8, "little")
    m.memory.statics[i.ONCE_WORD] = 0
    if kind == "getter" and case["state"] == 0:
        m.memory.put_bytes(r.OBJ, bytes([i.MARK]) * r.SPAN)
    m.memory.write(FLAG, 1, case["flag"])
    m.memory.write(FLAG_REF, 8, FLAG)
    regs = {"handler": {}, "call_mut": {x.RDI: FLAG_REF}, "call_once": {x.RDI: FLAG_REF}, "dtor": {x.RDI: t.SLOT},
            "getter": {}}[kind]
    try:
        m.execute(ENTRIES[kind], regs, (x.RETURN_SENTINEL,))
        ended = "return" if kind in ("handler", "call_mut", "call_once", "dtor") else "return(%s)" % m.name(
            m.regs[x.RAX])
    except t.End as stop:
        ended = str(stop)
    except x.Halt as stop:
        ended = "halt:%s" % stop
    return {"end": ended, "fork": m.memory.read(FORK, 8), "flag": m.memory.read(FLAG, 1),
            "state": m.memory.read(t.STATE, 1), "slot": m.name(m.memory.read(t.SLOT, 8)),
            "strong": m.memory.read(r.OBJ, 8), "weak": m.memory.read(r.OBJ + 8, 8),
            "providers": ",".join(m.log) or "-", "events": " ".join(m.tls) or "-"}


HEAD = ("case", "entry", "fork_before", "flag_before", "state_before", "strong_before", "weak_before", "atfork",
        "end", "fork_after", "flag_after", "state_after", "slot_after", "strong_after", "weak_after", "providers",
        "events")
OUT = ("end", "fork", "flag", "state", "slot", "strong", "weak", "providers", "events")


def derive(image, patches=None):
    m = ForkRig(image, patches)
    lines = []
    for kind, case in cases():
        out = run(m, kind, case)
        values = (case["name"], "%#x" % ENTRIES[kind], case["fork"], case["flag"], case["state"], case["strong"],
                  case["weak"], case["atfork"], *(out[k] for k in OUT))
        lines.append("\t".join(str(v) for v in values))
    return "#" + "\t".join(HEAD) + "\n" + "\n".join(lines) + "\n", m.seen


def static_facts(image, md):
    relative = image.relative()
    for slot, target in SLOTS.items():
        t.need(relative.get(slot) == target, "slot %#x" % slot)
    _, fdes = t.eh_frame_records(image.blob, image.sections)
    bodies = {}
    for start, end in FDES:
        t.need(image.exact_fde(start) == (start, end), "FDE %#x" % start)
        t.need([row["lsda"] for row in fdes if row["start"] == start] == [None], "no LSDA at %#x" % start)
        body = bytes(image.blob[image.offset(start):image.offset(end)])
        rows = list(md.disasm(body, start))
        t.need(sum(row.size for row in rows) == len(body), "Capstone partition %#x" % start)
        bodies["%#x" % start] = {"end": "%#x" % end, "instructions": len(rows),
                                 "sha256": hashlib.sha256(body).hexdigest()}
    handler = next(md.disasm(bytes(image.blob[image.offset(HANDLER):image.offset(HANDLER_END)]), HANDLER))
    t.need((handler.mnemonic, i.rip_target(handler)) == ("lock inc", FORK), "fork handler")
    stub = list(md.disasm(bytes(image.blob[image.offset(ATFORK):image.offset(ATFORK) + 16]), ATFORK))
    t.need([row.mnemonic for row in stub[:3]] == ["endbr64", "mov", "jmp"] and stub[1].op_str.startswith("rcx, ")
           and i.rip_target(stub[1]) == DSO_HANDLE and int(stub[2].op_str, 16) == ATFORK_PLT, "pthread_atfork stub")
    plt = next(md.disasm(bytes(image.blob[image.offset(ATFORK_PLT):image.offset(ATFORK_PLT) + 6]), ATFORK_PLT))
    t.need(plt.mnemonic == "jmp" and i.rip_target(plt) == ATFORK_GOT, "__register_atfork PLT")
    dyn, strings, rela = image.named[".dynsym"], image.named[".dynstr"], image.named[".rela.plt"]
    bound = None
    for at in range(rela["offset"], rela["offset"] + rela["size"], 24):
        slot, info, _ = struct.unpack_from("<QQq", image.blob, at)
        if slot == ATFORK_GOT:
            name_at = struct.unpack_from("<I", image.blob, dyn["offset"] + 24 * (info >> 32))[0] + strings["offset"]
            bound = (info & 0xFFFFFFFF, image.blob[name_at:image.blob.index(b"\0", name_at)].decode())
    t.need(bound == (7, "__register_atfork"), "__register_atfork JUMP_SLOT %s" % (bound,))
    at, text = TEMPLATE
    t.need(bytes(image.blob[image.offset(at):image.offset(at) + len(text)]) == text, "atfork panic template")
    for record, (path, line, column) in LOCATIONS.items():
        got, got_line, got_column = image.location(record, relative)
        same = got == path if path.startswith("library/") else got.endswith("/z_vendor/" + path)
        t.need(same and (got_line, got_column) == (line, column), "Location %#x: %s" % (record, got))
    section = [s for s in image.sections if s["address"] <= FORK < s["address"] + s["size"]]
    t.need(len(section) == 1 and section[0]["name"] == ".bss" and section[0]["type"] == 8, "0x64fff30 in .bss")
    return {"fde_bodies": bodies, "handler": "%s %s" % (handler.mnemonic, handler.op_str),
            "atfork": {"slot": "%#x" % ATFORK_SLOT, "stub": "%#x" % ATFORK, "dso_handle": "%#x" % DSO_HANDLE,
                       "plt": "%#x" % ATFORK_PLT, "got": "%#x" % ATFORK_GOT,
                       "binding": "R_X86_64_JUMP_SLOT __register_atfork"},
            "slots": {"%#x" % k: "%#x" % v for k, v in sorted(SLOTS.items())},
            "template": "%#x %s" % (at, text.hex()),
            "locations": {"%#x" % k: "%s:%d:%d" % v for k, v in sorted(LOCATIONS.items())},
            "fork_counter": {"va": "%#x" % FORK, "section": ".bss"}}


CONTROLS = {  # name -> (patches, rows expected to change)
    "handler-inc-to-dec": ({0x5BB99B3: 0x0D}, True),
    "atfork-handler-plus1": ({0x5BB9665: 0x48}, True),
    "call-mut-flag-compare-2": ({0x5BB965F: 0x02}, True),
    "call-once-status-test-inverted": ({0x5BB96EB: 0x74}, True),
    "dtor-state-store-3": ({0x5BB9637: 0x03}, True),
    "dtor-dec-to-inc": ({0x5BB9641: 0x00}, True),
    "getter-state-compare-2": ({0x5BB9739: 0x02}, True),
    "getter-slot-0x4b0": ({0x5BB9748: 0x50}, True),
    "padding-after-call-mut": ({0x5BB96BE: 0x90}, False),
}


EXPECTED_README_MD_EXACT = ['# RE-001: interpret the #115 thread_rng fork handler 0x5bb99b0, its registration 0x5bb9650/0x5bb96c0, the TLS destructor 0x5bb9630 and the getter 0x5bb9730', '', '- Component ID: foundation (issue #3906, RNG begin/refill caller boundary)', '- Target release and full SHA-256: Linux x86-64 node #115,', '  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`', '- Source commit / reference commit: base `2de97809a8`', '- Claim status: observation (interpreted target bytes with hooked imports).', '  Source names (rand 0.8.5, std, glibc) are inferences from Location', '  records, message bytes and dynamic symbols listed below.', '- Scope included and excluded: the five complete FDEs `0x5bb99b0..0x5bb99b9`', '  (fork handler), `0x5bb9650..0x5bb96be` and `0x5bb96c0..0x5bb972e` (the', '  closure behind the vtable `0x64bd6a0` that', '  [RE-001-node115-thread-rng-init-emulation](../RE-001-node115-thread-rng-init-emulation/README.md)', '  passes to the call through `0x64df9f0`), `0x5bb9630..0x5bb964b` (the', '  destructor `0x5bb9340` registers) and `0x5bb9730..0x5bb9781` (a standalone', "  TLS getter). Excluded: `fork()`, glibc's `__register_atfork`, the panic", '  bodies and the call through `0x64df9f0` itself.', '', '## Reproduce', '', 'From the repository root, with the hydrated pinned artifact, Python 3.12.3', 'and Capstone 5.0.7:', '', '```sh', 'python3 -B research/work-items/RE-001-node115-thread-rng-fork-handler-emulation/verify.py', '```', '', "`verify.py` imports the init packet's rig, so it runs the TLS rig too. It", 'maps the eight bytes of the `.bss` fork counter `0x64fff30` as writable', 'packet-local memory and re-derives every row and fact in about two', 'seconds. It fails on any difference from [rows.tsv](rows.tsv) or', '[verification.json](verification.json). `--write` regenerates both after', 'review. The captured node is never executed.', '', '## Evidence', '', 'Coordinates are ELF virtual addresses.', '', 'Static facts (`verification.json`):', '', '- None of the five FDEs has an LSDA. They hold 2, 25, 25, 9 and 19', '  instructions.', '- `0x5bb99b0` is `lock inc qword ptr [rip + 0x946578]` on `0x64fff30`, then', '  `ret`. `0x64fff30` lies in `.bss` and is the fork counter that the draw', '  window `0x150139d` reads', '  ([RE-001-node115-rng-reseed-emulation](../RE-001-node115-rng-reseed-emulation/README.md)).', '- Slot `0x64ec1c0 -> 0x63f09f0`. That stub runs `endbr64`, then', '  `mov rcx,[0x64efa20]`, then `jmp 0x63f1b90`. `0x63f1b90` jumps through GOT', '  `0x64eea18`, which is `R_X86_64_JUMP_SLOT __register_atfork`. Inference:', "  glibc's static `pthread_atfork` wrapper, which adds `__dso_handle`.", '- On a nonzero result, the closure passes template `0x43b1e1` (byte `0x26`,', '  the 38 bytes "libc::pthread_atfork failed with code ", then `c0 00`), the', '  `i32` formatter slot `0x64e02e0 -> 0x1688c00` and Location `0x64bd740` =', '  `rand-0.8.5/src/rngs/adapter/reseeding.rs:327:17` to slot', '  `0x64df6b8 -> 0x1680e80`. A taken flag calls slot `0x64df830 -> 0x1680c10`', '  with Location `0x64bd6c8` = `library/std/src/sync/once.rs:159:50`.', '', 'Observations from the interpreted rows ([rows.tsv](rows.tsv), 19 rows):', '', '- **Fork handler.** It adds 1 to the 64-bit counter, wrapping', '  `2^64-1 -> 0` (`2^63-1 -> 2^63` passes the sign boundary that the draw', '  window tests).', '- **Registration.** `0x5bb9650` and `0x5bb96c0` behave identically. Each', '  reads the one-byte flag behind its captured pointer and clears it. For', '  flag 1 it calls `0x63f09f0(0x5bb99b0, 0x5bb99b0, 0x5bb99b0)`: the same', '  handler for prepare, parent and child. A zero result returns. A nonzero', '  result (12) raises the formatted panic with that status. A flag of 0', '  raises the unwrap panic. Neither panic has a landing pad.', '- **TLS destructor `0x5bb9630`.** It always stores state 2 first. For an old', '  state 1 it decrements the strong count. At zero it tail-jumps through slot', '  `0x64e09a0` to the Rc drop `0x5bb99c0`, which frees the `0x170`-byte box', '  once the weak count also reaches zero. Old states 0 and 2 only receive', '  the 2.', '- **Getter `0x5bb9730`.** The same TLS sequence as the prologue of', '  `0x1501360`, as one function. It returns the Rc pointer in RAX with the', '  strong count incremented. An alive slot gives strong 2. A new slot runs', '  the init closure through `0x5bb9340` and gives strong 2. A destroyed slot', '  raises the access panic with Location `0x64bd6e0`. Strong `2^64-1` stores', '  0 and reaches `ud2` at `0x5bb977f`. Inference: `rand::thread_rng()`.', '', 'Inference (POSIX `pthread_atfork` semantics, not modelled): each `fork()`', "runs prepare and then parent or child. Each process's counter then exceeds", "a ThreadRng's stored epoch E by 2. The window computes `E - (E + 2)`, whose", 'sign bit is set, so the next block reseeds before it refills.', '', 'Executed instructions: `0x5bb99b0` 2/2, `0x5bb9650` 25/25, `0x5bb96c0`', '25/25, `0x5bb9630` 9/9, `0x5bb9730` 19/19.', '', 'Byte controls (`verification.json`; every row re-derived on patched bytes):', '', '| Patch | Bytes | Rows changed |', '| --- | --- | ---: |', '| handler `inc -> dec` at `0x5bb99b3` | `05->0d` | 4 |', '| handler pointer +1 at `0x5bb9665` | `47->48` | 2 |', '| `0x5bb9650` flag compare 1 -> 2 at `0x5bb965f` | `01->02` | 2 |', '| `0x5bb96c0` status test `jne -> je` at `0x5bb96eb` | `75->74` | 2 |', '| destructor state store 2 -> 3 at `0x5bb9637` | `02->03` | 5 |', '| destructor `dec -> inc` at `0x5bb9641` | `08->00` | 3 |', '| getter state compare 1 -> 2 at `0x5bb9739` | `01->02` | 1 |', '| getter slot `-0x4a8 -> -0x4b0` at `0x5bb9748` | `58->50` | 2 |', '| padding after `0x5bb9650` at `0x5bb96be` | `cc->90` | 0 (expected) |', '', '## Implementation and comparison', '', 'No Rust code changes. `node115-rng-buffer-selection` takes the global', 'counter as the `epoch` argument of `begin`. This packet identifies the', "counter's only interpreted writer, the handler `0x5bb99b0`. The counter", 'stays a caller-supplied input.', '', '## Results and limitations', '', '19/19 rows derive from the target bytes. All instructions of the five FDEs', 'ran, and 9/9 byte controls behave as declared. No byte window, gate or', 'generated file changes.', '', 'Limits: `fork()` and `__register_atfork` are not modelled, so the per-fork', 'increment of 2 is an inference. No other writer of `0x64fff30` was', 'searched. The call through `0x64df9f0` that runs the closure once is', 'hooked in the init packet.', '', 'Next question: which other #115 functions test `fs:[-0x4a0]` and call', '`0x5bb9340`? A census of those inlined thread_rng sites would bound the', 'users of this ThreadRng box.']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if readme_md_exact_mismatch(open(_exact_dir / 'README.md').read().splitlines()):
        raise AssertionError('README.md exact mismatch')
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image = x.load_image()
    t.static_facts(image)  # pins the shared TLS facts and loads the LSDA table
    md = t.Cs(t.CS_ARCH_X86, t.CS_MODE_64)
    facts = static_facts(image, md)
    text, seen = derive(image)
    coverage = {}
    for lo, hi in FDES:
        rows = [row.address for row in md.disasm(bytes(image.blob[image.offset(lo):image.offset(hi)]), lo)]
        coverage["%#x" % lo] = "%d/%d" % (len([va for va in rows if va in seen]), len(rows))
    reference = text.splitlines()
    controls = {}
    for name, (patches, must_differ) in CONTROLS.items():
        for va, byte in patches.items():
            t.need(image.blob[image.offset(va)] != byte, "control %s is not a change" % name)
        mutated, _ = derive(image, patches)
        diff = [a.split("\t")[0] for a, b in zip(reference, mutated.splitlines()) if a != b]
        t.need(bool(diff) == must_differ, "control %s changed %d rows" % (name, len(diff)))
        controls[name] = {"patches": {"%#x" % va: "%02x->%02x" % (image.blob[image.offset(va)], byte)
                                      for va, byte in patches.items()},
                          "rows_changed": len(diff), "first": diff[0] if diff else None,
                          "expected_to_differ": must_differ}
    result = {
        "target_sha256": x.SHA256, "capstone": t.CAPSTONE, "coordinate_system": "ELF virtual addresses", **facts,
        "rows": len(reference) - 1, "rows_sha256": hashlib.sha256(text.encode()).hexdigest(),
        "executed": coverage, "controls": controls,
        "limits": "Hooks stand in for pthread_atfork 0x63f09f0, the formatted panic 0x1680e80, the unwrap panic "
                  "0x1680c10, the access panic, the init closure's imports and the deallocator. Fork events "
                  "themselves are not modelled. The captured node is not run.",
    }
    rendered = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if args.write:
        (PACKET / "rows.tsv").write_text(text)
        (PACKET / "verification.json").write_text(rendered)
    else:
        t.need((PACKET / "rows.tsv").read_text() == text, "rows.tsv drift: rerun with --write after review")
        t.need((PACKET / "verification.json").read_text() == rendered, "verification.json drift")
    print(json.dumps({"rows": len(reference) - 1, "executed": coverage,
                      "controls": {k: v["rows_changed"] for k, v in controls.items()}}, sort_keys=True))


if __name__ == "__main__":
    main()
