"""RE-004, node #115. Static differential of the stored-index branch."""
import argparse
import io
import itertools
import json
from pathlib import Path
import runpy
import struct
import sys

from elftools.elf.elffile import ELFFile

sys.path.insert(0, "tools")
import x86_115 as x

P = Path(__file__).resolve().parent
B = runpy.run_path("research/work-items/RE-004-node115-spot-pair-books/census.py")
D, Q, Image, sha, check = (B[k] for k in ("D", "Q", "Image", "sha", "check"))
VA, LOC, RESUME = 0x2360700, 0x6437528, 0x63f0a50
ERROR, ALLOC, ALIGNED, BOUNDS, FREE = 0x64df498, 0x64df480, 0x64df590, 0x64df620, 0x64df4a0
BASES = [ERROR, ALLOC, ALIGNED, LOC, BOUNDS, ERROR, FREE, RESUME]
OUT, IT, BOOKS, IDS, DATA, DST, EXC = [x.HEAP_BASE+i*4096 for i in range(7)]


def compiled(path, node, plain=False):
    match = []
    model = Image(path / "books")
    for p in path.glob("books.books*.rcgu.o"):
        elf = ELFFile(io.BytesIO(p.read_bytes()))
        for sym in elf.get_section_by_name(".symtab").iter_symbols():
            if "4list17h" in sym.name and sym["st_info"]["type"] == "STT_FUNC":
                match.append((elf, sym))
    (elf, sym), = match
    body = elf.get_section(sym["st_shndx"])
    code = body.data()
    table = ELFFile(io.BytesIO(model.data)).get_section_by_name(".symtab")
    addr, = [s["st_value"] for s in table.get_symbol_by_name(sym.name)]
    check(not sym["st_value"] and sym["st_size"] == len(code) == len(model.code(addr)), "symbol")
    fields = list(D["relocations"](elf, body))
    for f, base in zip(fields, BASES, strict=True):
        kind, role = (2, "anon.") if base == LOC else (4, "_Unwind_Resume") if base == RESUME else (
            9, next(k for k, (slot, _) in B["SLOTS"].items() if slot == base))
        check(role in f["symbol"] and (f["kind"], f["addend"]) == (kind, -4), "RELA")
    if not plain:
        D["verify_section"](node, body, VA, ".text", fields, BASES)
        check(model.cfi(addr) == node.cfi(VA) and model.sites(addr) == node.sites(VA), "unwind")
    return code, dict(name=sym.name, fields=fields, cfi=model.cfi(addr).hex(),
                      frame=model.frame(addr), sites=model.sites(addr))


def machine(im, code, sites, fields=None):
    m = x.Machine(im)
    pos, bases = VA, []
    while pos < VA+len(code):
        row = x.decode(lambda a, n: code[a-VA:a-VA+n], pos)
        if row.op == "call" or row.rip_at is not None:
            dest = BASES[len(bases)]
            direct = row.op == "call"
            attr = "b" if row.op == "lea" else "a"
            original = row.target if direct else getattr(row, attr)[4]
            if fields is None:
                check(original == dest, "target operand")
            else:
                f = fields[len(bases)]
                check(original == row.next and f["offset"] == row.next-VA-4, "operand position")
                if direct:
                    row.target = dest
                else:
                    check(getattr(row, attr) == ("m", None, None, 1, row.next, False), "RIP base")
                    setattr(row, attr, ("m", None, None, 1, dest, False))
            bases.append(dest)
            if dest == BOUNDS:
                fault = pos - VA
        m.cache[pos] = row
        pos = row.next
    check(bases == BASES and pos == VA+len(code), "instruction range")
    m.memory.statics = {a: a for a in [ERROR, ALLOC, ALIGNED, BOUNDS, FREE]}
    (pad,) = [p for start, length, p, action in sites if start <= fault < start+length
              and p and not action]
    check(VA+pad in m.cache, "bounds pad")
    m.pad = VA+pad
    def read(va, count):
        check(VA <= va and va+count <= VA+len(code), "outside body")
        return code[va-VA:va-VA+count]
    m.read_code = read
    return m


class Bounds(Exception):
    pass


class Stop(Exception):
    pass


def probe(m, ids, length, fail=False, count=None):
    n = len(ids) if count is None else count
    mem = m.memory
    mem.reset(7*4096)
    def put(addr, *words):
        mem.put_bytes(addr, struct.pack("<"+"Q"*len(words), *words))
    put(IT, IDS, IDS+8*n, BOOKS)
    put(BOOKS, length, DATA, length)
    put(IDS, *ids)
    before = mem.bytes_at(OUT, 24)
    trace = []
    def hook(event, arity):
        def record(cpu):
            trace.append([event]+[cpu.regs[r] for r in (x.RDI, x.RSI, x.RDX)[:arity]])
            if event == "bounds":
                raise Bounds
            if event in ("error", "resume"):
                raise Stop
            cpu.regs[x.RAX] = DST if event == "alloc" and not fail else 0
        return record
    m.slots = {ALLOC: hook("alloc", 1), ERROR: hook("error", 2), FREE: hook("free", 3),
               BOUNDS: hook("bounds", 3), ALIGNED: hook("aligned", 2)}
    m.calls = {RESUME: hook("resume", 1)}
    try:
        try:
            result = m.run(VA, {x.RDI: OUT, x.RSI: IT})
        except Bounds:
            # Transfer to the recorded cleanup with a synthetic exception.
            m.stub(lambda cpu: None)
            m.regs[x.RAX], m.regs[x.RDX] = EXC, 0
            pc = m.pad
            for _ in range(24):
                m.seen.add(pc)
                pc = m.step(m.cache[pc])
            raise AssertionError("cleanup did not resume")
        check(result == OUT, "sret")
        trace.append(["returned", *struct.unpack("<QQQ", mem.bytes_at(OUT, 24))])
    except Stop:
        check(mem.bytes_at(OUT, 24) == before, "published on failure")
    expected = [["alloc", 16*n]] if n else []
    if n >= 1 << 59:
        expected = [["error", 0, (16*n) % (1 << 64)]]
    elif fail:
        expected.append(["error", 8, 16*n])
    else:
        for i, value in enumerate(ids):
            if value >= length:
                expected.extend([["bounds", value, length, LOC], ["free", DST, 16*n, 0],
                                 ["resume", EXC]])
                break
            check(struct.unpack("<QQ", mem.bytes_at(DST+i*16, 16)) == (value, DATA+288*value),
                  "descriptor")
        else:
            expected.append(["returned", n, DST if n else 8, n])
    check(trace == expected, f"event mismatch {trace} != {expected}")
    return trace


def cases(m):
    results = []
    for length in range(4):
        for n in range(5):
            for ids in itertools.product([0, 1, 2, 3, 2**64-1], repeat=n):
                results.append(probe(m, ids, length))
    controls = [probe(m, (), 0, True, count) for count in
                (1, 17, (1 << 59)-1, 1 << 59, (1 << 60)-1, 1 << 60)]
    return dict(count=len(results), digest=sha(json.dumps(results, sort_keys=True).encode()),
                allocation_controls=controls, repeated=probe(m, [2, 1, 2], 3),
                late_failure=probe(m, [2, 3, 1], 3))


def controls(node, target, sites):
    # Mutate actual decoded operands in scratch buffers, independent of the SHA guard.
    results = []
    for off, before, after, args in [
            (0x1b, 0x3f, 0x7f, ([0], 1)),
            (0xab, 0x73, 0x77, ([1], 1)),
            (0xb4, 5, 4, ([1], 2)),
            (0xc1, 8, 0, ([1], 2)),
            (0x103, 8, 4, ([], 0, True, 1)),
            (0x11f, 4, 3, ([0, 2], 2)),
        ]:
        check(target[off] == before, hex(off))
        changed = bytearray(target)
        changed[off] = after
        mutant = machine(node, bytes(changed), sites)
        try:
            probe(mutant, *args)
        except (ValueError, KeyError, x.Halt) as exc:
            results.append([hex(VA+off), before, after, args, type(exc).__name__, str(exc)])
        else:
            raise ValueError("survived " + hex(off))
    return results


def main(out, generate):
    node = Image(Q["NODE"])
    target = node.code(VA)
    caller = {i.address: i for i in node.instructions(0x2bb33a0)}
    check(Q["direct"](caller[0x2bb355a]) == VA and
          Q["direct"](caller[0x2bb350a]) == 0x234c8e0, "calls")
    check(caller[0x2bb3525].operands[2].imm == 344 and
          caller[0x2bb352c].operands[1].mem.disp == 88 and
          caller[0x2bb3531].operands[1].mem.disp == 96 and
          caller[0x2bb3536].operands[1].mem.scale == 8 and
          caller[0x2bb353a].operands[1].mem.disp == 0x3ad8, "stored index source")
    context = [[hex(a), i.bytes.hex(), i.mnemonic, i.op_str] for a, i in caller.items()
               if 0x2bb3500 <= a <= 0x2bb355a]
    elf = ELFFile(io.BytesIO(node.data))
    dyn = {a: (k, v) for a, k, v in
           struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())}
    slots = {k: pair for k, pair in B["SLOTS"].items() if pair[0] in BASES}
    for slot, addr in slots.values():
        check(dyn[slot] == (8, addr), "GOT destination")
    check(dyn[LOC] == (8, 0x44e6b2) and
          node.read(0x44e6b2, 15, ".rodata") == b"l1/src/books.rs" and
          node.read(LOC+8, 16, ".data.rel.ro") == struct.pack("<QII", 15, 14, 16),
          "bounds location")
    code, model = compiled(out / "a", node)
    check((code, model) == compiled(out / "b", node), "build drift")
    other, alt = compiled(out / "plain", node, plain=True)
    check((len(code), len(target), len(other)) == (307, 307, 315), "extent")
    masks = [{k: v for k, v in f.items() if k != "symbol"} for f in model["fields"]]
    metrics = B["compare"](code, target, masks)
    check(metrics["relocation_qualified"] and not metrics["raw_equal"], "raw")
    sites = node.sites(VA)[0]
    left = machine(node, target, sites)
    report = cases(left)
    coverage = []
    for m in [left, machine(node, code, model["sites"][0], model["fields"]),
              machine(node, other, alt["sites"][0], alt["fields"])]:
        if m is not left:
            check(report == cases(m), "case disagreement")
        coverage.append(dict(seen=len(m.seen), total=len(m.cache),
                             missed=[hex(i-VA) for i in m.cache if i not in m.seen]))
    rejected = controls(node, target, sites)
    twins = runpy.run_path("research/work-items/RE-004-node115-spot-slot-collection/census.py")
    image = twins["base"].ref.x.load_image(expected=Q["SHA"])
    hits = twins["twins"](image, code, masks)
    check(hex(VA) in hits, "masked search")
    record = dict(**node.frame(VA), **metrics, source_body_sha256=sha(code),
                  target_body_sha256=sha(target), relocations=masks, model=model,
                  target_cfi=node.cfi(VA).hex(), target_sites=node.sites(VA),
                  targets=list(map(hex, BASES)), text_hits=hits)
    doc = dict(node_sha256=Q["SHA"], records=[record], slots=slots, context=context,
               plain=dict(**alt, source_hex=other.hex(), source_sha256=sha(other)),
               cases=report, coverage=coverage, rejected=rejected, external=D["external_edges"](node))
    for file, data in [("books.bin", code), ("stored.json", (json.dumps(doc, indent=2, sort_keys=True)+"\n").encode())]:
        if generate:
            (P/file).write_bytes(data)
        check((P/file).read_bytes() == data, "stale "+file)
        print(file, sha(data))
    print("RE-004 #115", Q["SHA"], "two builds agree")
    print(hex(VA), metrics["raw_equal_bytes"], "/", len(code), "raw, eight placements, CFI/LSDA agree")
    print("matching starts", hits, "plain length", len(other))
    print("fixtures", report["count"], "allocation controls", len(report["allocation_controls"]))
    print("coverage", coverage, "mutations rejected", len(rejected))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("out", type=Path)
    parser.add_argument("--generate", action="store_true")
    args = parser.parse_args()
    main(args.out, args.generate)
