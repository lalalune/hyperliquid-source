#!/usr/bin/env python3
"""RE-001 #3906: Vec-owning LockId::track twins 0x4f122c0 / 0x4f152a0 in node #115.

Static only. Without arguments, re-derive the target observations from the
pinned binary. With a build directory from build.sh, also measure the probe
and assert the recorded residual (this is a negative result: no window).
"""
import difflib
import re
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path[:0] = [str(ROOT/"research/work-items/RE-001-node115-foundation-lock-sender-scope"), str(ROOT/"tools")]
import capstone  # noqa: E402
import rebuild as lock  # noqa: E402

TWINS = {0x4f122c0: dict(caller=[0x5a6ea10], run=0x4fcb590, loc=0x64b8be0),
         0x4f152a0: dict(caller=[0x4e47a7c, 0x4e47b9b], run=0x4fcac10, loc=0x649ee50)}
SIZE, ITEM_DROP = 2613, 0x5b0c670
RUN_AT, DROP_AT = [0x8c, 0x842], [0x9ad, 0x9fd]
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
MD.detail = True


def uleb(b, p):
    r = s = 0
    while True:
        c = b[p]
        p += 1
        r |= (c & 0x7f) << s
        s += 7
        if c < 0x80:
            return r, p


def callsites(table):
    assert table[0] == 0xff
    p = 2
    if table[1] != 0xff:
        _, p = uleb(table, p)
    assert table[p] == 1
    n, p = uleb(table, p + 1)
    end, rows = p + n, []
    while p < end:
        row = []
        for _ in range(4):
            v, p = uleb(table, p)
            row.append(v)
        rows.append((row[0], row[0] + row[1], row[2], row[3]))
    return rows


def fields(code, base):
    """Byte offsets of rel32 displacements (rip-relative operands, direct calls/jumps out of the body)."""
    out = set()
    for i in MD.disasm(code, base):
        off = i.address - base
        if i.disp_offset and "rip" in i.op_str:
            out.update(range(off + i.disp_offset, off + i.disp_offset + 4))
        elif i.bytes[0] in (0xe8, 0xe9) and len(i.bytes) == 5:
            dest = i.address + 5 + struct.unpack_from("<i", i.bytes, 1)[0]
            if not base <= dest < base + len(code):
                out.update(range(off + 1, off + 5))
    return out


def location(target, at):
    size, line, col = struct.unpack("<QII", target.read(at + 8, 16))
    return target.read(target.relative[at], size).decode(), line, col


def norm(code):
    out = []
    for i in MD.disasm(code, 0):
        s = f"{i.mnemonic} {i.op_str}"
        s = re.sub(r"\[rip( [+-] 0x[0-9a-f]+)?\]", "[rip+X]", s)
        s = re.sub(r"0xffffffffffff[0-9a-f]{4}$", "qword ptr [rip+X]", s)  # relaxed GOTTPOFF
        if i.mnemonic.startswith("j") or i.mnemonic == "call":
            s = re.sub(r"0x[0-9a-f]+", "T", s)
        out.append((i.address, s))
    return out


EXPECTED_SCOPE_4F18BD0_RS_EXACT = ['// Second probe, for 0x4f18bd0: unit result (tail-call bypass) and an', '// environment owning Option<(Arc, String, u64)> whose None skips every drop.', 'pub mod chans {', '    use super::*;', '    use std::hint::black_box;', '    #[inline(never)]', '    #[track_caller]', '    pub fn drive2(id: &LockId, x: &[u64; 2], a: bool) {', '        let job: Option<(std::sync::Arc<[u64; 4]>, String, u64)> = black_box(None);', '        let y = black_box([0u64; 4]);', '        let env = (job, x, &y);', '        scope(id, #[inline(never)] move || work(env), a);', '    }', '}']

def scope_4f18bd0_rs_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_SCOPE_4F18BD0_RS_EXACT else 'scope-4f18bd0.rs'

EXPECTED_SCOPE_RS_EXACT = ['// Spawned worker scope: the environment owns a Vec of 24-byte items with an', '// out-of-line drop, plus three borrowed words; the result is returned in memory.', 'pub mod chans {', '    use super::*;', '    use std::hint::black_box;', '', '    pub struct Item([u64; 3]);', '', '    impl Drop for Item {', '        #[inline(never)]', '        fn drop(&mut self) {', '            work(&self.0)', '        }', '    }', '', '    #[inline(never)]', '    #[track_caller]', '    pub fn drive2(id: &LockId, x: &[u64; 2], a: bool) {', '        let items: Vec<Item> = black_box(Vec::new());', '        let y = black_box([0u64; 4]);', '        let env = (items, x, &y, x);', '        black_box(scope(id, #[inline(never)] move || ret::<_, [u64; 16]>(env), a));', '    }', '}']

def scope_rs_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_SCOPE_RS_EXACT else 'scope.rs'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if scope_4f18bd0_rs_exact_mismatch(open(_exact_dir / 'scope-4f18bd0.rs').read().splitlines()):
        raise AssertionError('scope-4f18bd0.rs exact mismatch')
    if scope_rs_exact_mismatch(open(_exact_dir / 'scope.rs').read().splitlines()):
        raise AssertionError('scope.rs exact mismatch')
    target = lock.Target()
    print("node115", lock.SHA)
    bodies, tables = {}, {}
    for start, info in TWINS.items():
        fde = target.fdes[start]
        assert fde["section"] == ".text" and fde["end"] - start == SIZE
        body = bodies[start] = target.body(start)
        tables[start] = callsites(target.read(fde["lsda"], 512))
        # Direct callers: decode the caller FDE from its start to confirm the E8 is an instruction.
        found = []
        for site in info["caller"]:
            owner = max(s for s in target.fdes if s <= site)
            ins = {i.address: i for i in MD.disasm(target.body(owner), owner)}
            i = ins[site]
            assert i.mnemonic == "call" and int(i.op_str, 16) == start
            prev = [ins[a] for a in sorted(ins) if site - 40 <= a < site]
            assert any(p.mnemonic == "xor" and p.op_str == "ecx, ecx" for p in prev)
            lea = [p for p in prev if p.mnemonic == "lea" and p.op_str.startswith("r8, [rip")]
            assert lea and lea[-1].address + lea[-1].size + lea[-1].disp == info["loc"]
            found.append(site)
        print(hex(start), "FDE", hex(start), hex(fde["end"]), "LSDA", hex(fde["lsda"]),
              "callers", [hex(s) for s in found], "allow_rayon=0 location", location(target, info["loc"]))
        for at in RUN_AT:
            assert body[at] == 0xe8 and start + at + 5 + struct.unpack_from("<i", body, at + 1)[0] == info["run"]
        for at in DROP_AT:
            assert body[at] == 0xe8 and start + at + 5 + struct.unpack_from("<i", body, at + 1)[0] == ITEM_DROP
        print("  closure", hex(info["run"]), "at", [hex(a) for a in RUN_AT],
              "element drop", hex(ITEM_DROP), "at", [hex(a) for a in DROP_AT])
    a, b = (bodies[s] for s in TWINS)
    diff = [i for i in range(SIZE) if a[i] != b[i]]
    fa, fb = fields(a, 0x4f122c0), fields(b, 0x4f152a0)
    assert fa == fb and set(diff) <= fa
    assert tables[0x4f122c0] == tables[0x4f152a0] and len(tables[0x4f122c0]) == 25
    print("twins: %d differing bytes, all inside %d rel32 field bytes; equal LSDA call-site tables (%d rows)"
          % (len(diff), len(fa), len(tables[0x4f122c0])))
    # Element stride: cleanup frees capacity * 24 (shl 3; lea (rax,rax,2)) with align 8.
    assert a.count(bytes.fromhex("48c1e003488d3440")) == 2
    print("env Vec<24-byte element> dealloc pattern present twice")
    if len(sys.argv) > 1:
        probe(Path(sys.argv[1]), target, a, tables[0x4f122c0])
        arc(Path(sys.argv[1]) / "arc", target)


def probe(directory, target, body, table):
    first = lock.extract(directory / "first")
    assert first == lock.extract(directory / "repeat")
    name, code, rows, lsda, data = first
    print("probe", name, len(code), "bytes (target", len(body), ")")
    src = callsites(lsda)
    same = [r == t for r, t in zip(src, table)]
    shifted = [(s, t) for s, t in zip(src, table) if s != t]
    assert len(src) == 25 and sum(same) == 18
    assert all(s[3] == t[3] for s, t in zip(src, table))
    print("LSDA rows equal", sum(same), "of 25; the rest differ only by landing pad or later offsets:",
          [(hex(s[2]), hex(t[2])) for s, t in shifted])
    x, y = norm(body), norm(code)
    sm = difflib.SequenceMatcher(None, [s for _, s in x], [s for _, s in y], autojunk=False)
    blocks = [op for op in sm.get_opcodes() if op[0] != "equal"]
    for tag, i1, i2, j1, j2 in blocks:
        print("residual", tag, "target", [f"{x[k][0]:#x} {x[k][1]}" for k in range(i1, i2)],
              "probe", [f"{y[k][0]:#x} {y[k][1]}" for k in range(j1, j2)])
    assert len(blocks) == 3 and x[blocks[0][1]][0] == 0x93b
    raw = sum(p == q for p, q in zip(code, body))
    print("raw-equal bytes at equal offsets", raw, "of", len(code), "(offsets shift after the residual)")


def residual(body, code):
    x, y = norm(body), norm(code)
    sm = difflib.SequenceMatcher(None, [s for _, s in x], [s for _, s in y], autojunk=False)
    blocks = [op for op in sm.get_opcodes() if op[0] != "equal"]
    out = []
    for tag, i1, i2, j1, j2 in blocks:
        t = [f"{x[k][0]:#x} {x[k][1]}" for k in range(i1, i2)]
        p = [f"{y[k][0]:#x} {y[k][1]}" for k in range(j1, j2)]
        print("residual", tag, "target", t, "probe", p)
        out.append((tag, [x[k][1] for k in range(i1, i2)], [y[k][1] for k in range(j1, j2)], x[i1][0]))
    return out


def arc(directory, target):
    """Same harness, other environment: does 0x4f18bd0 show the same pad residual?"""
    start = 0x4f18bd0
    fde = target.fdes[start]
    assert fde["end"] - start == 2602
    name, code, rows, lsda, data = lock.extract(directory)
    print("arc probe", name, len(code), "bytes; target", hex(start), fde["end"] - start)
    out = residual(target.body(start), code)
    assert out[0] == ("insert", [], ["mov rcx, r14"], 0x97d)
    assert out[1] == ("replace", ["mov rax, qword ptr [rip+X]", "dec qword ptr fs:[rax]"],
                      ["dec qword ptr fs:[rcx]"], 0x980)
    print("same TLS-offset pad residual; remaining blocks are the Arc field offset and its GOT call")


if __name__ == "__main__":
    main()
