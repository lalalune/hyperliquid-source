"""Predict the two plain Info API writer bodies without either height writer."""

import argparse
import json
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
COMPILER = "RE-009-i3910-statepair32"
READERS = "RE-009-i3910-db-markers"
SUBJECTS = (0x26A5100, 0x26A6650)
HEIGHT = (0x26A5890, 0x26A5F70)
JSON, MSG = 0x2A5, 0x3EA
STRIDES = {200, 208}

parser = argparse.ArgumentParser(allow_abbrev=False)
parser.add_argument("--root", type=Path, default=HERE.parents[2])
parser.add_argument("--rebuilt", type=Path)
parser.add_argument("--emit", action="store_true")
args = parser.parse_args() if __name__ == "__main__" else parser.parse_args([])
ROOT = args.root.resolve()
WORK = ROOT / "research/work-items"
TARGET = ROOT / "artifacts/node/115/hl-node"
sys.path[:0] = [str(WORK / COMPILER), str(WORK / READERS)]
from capstone.x86_const import X86_OP_IMM
from elftools.elf.elffile import ELFFile
import image
from image import SHA, Image, apply, body, datum
from compiler import check_graph, check_typed, digest
from objects import i32, one, require
from predict import Blind, BOOKS, PRODUCERS, RMP, gaps, instructions


class Disjoint(Blind):
    """Use the previous packet's disjoint archive reader, with a new blind set."""

    def __init__(self, root, target, shapes, fill):
        self.root = root
        self.trace, self.inputs, self.files, self.steps = {}, {}, {}, {}
        self.shapes = {p: shapes["plain96" if p in SUBJECTS else "pair96"]
                       for p in sorted(SUBJECTS + HEIGHT)}
        image.WINDOWS = {p: ("excluded", len(body(obj)), 0, 0) for p, obj in self.shapes.items()}
        with target.open("rb") as stream:
            Image.__init__(self, stream)
        for p in self.shapes:
            del self.index[p]
        del self.parts[".eh_frame_hdr"]
        self.bounds, self.frames_at = [], {}
        for group in ((SUBJECTS[0],), HEIGHT + (SUBJECTS[1],)):
            left = max(p for p in self.index if p < group[0])
            right = min(p for p in self.index if p > group[-1])
            beg, before = self.fde(left)
            end, after = self.fde(right)
            cie = beg + 4 - i32(before, 4)
            require(cie == end + 4 - i32(after, 4) and before[16] == after[16] == 4, "CIE bracket")
            table = beg + 17 + i32(before, 17)
            head = self.read(table, 4, ".gcc_except_table")
            require(head[:3] == b"\xff\xff\x01" and head[3] < 128, "predecessor cleanup header")
            f, ls = beg + len(before), table + ((4 + head[3] + 3) & ~3)
            self.bounds.append(dict(previous=left, next=right, previous_fde=beg, next_fde=end))
            for pc in group:
                obj = self.shapes[pc]
                self.frames_at[pc] = f, ls, cie
                f += len(bytes.fromhex(obj["fde"]))
                ls += len(bytes.fromhex(obj["lsda"]))
            require(f == end and ls == end + 17 + i32(after, 17), "frame or LSDA bracket")
        for part, column, name in [(".text", None, "body"), (".eh_frame", 0, "fde"),
                                   (".gcc_except_table", 1, "lsda")]:
            base, data = self.parts[part]
            raw = bytearray(data)
            for pc, obj in self.shapes.items():
                i = (pc if column is None else self.frames_at[pc][column]) - base
                size = len(bytes.fromhex(obj[name]))
                raw[i:i + size] = bytes([fill]) * size
            self.parts[part] = base, bytes(raw)

    def unwind(self, pc):
        f, ls, c = self.frames_at[pc]
        obj = self.shapes[pc]
        frame, cie = (bytearray.fromhex(obj[k]) for k in ("fde", "cie"))
        require(len(frame) == 84 and i32(frame, 12) == 1181 and frame[16] == 4, "writer FDE")
        struct.pack_into("<ii", frame, 4, f + 4 - c, pc - f - 8)
        struct.pack_into("<i", frame, 17, ls - f - 17)
        personality = one(k for k, v in self.dyn.items() if v == 0x5CAD7B0)
        struct.pack_into("<i", cie, 19, personality - c - 19)
        require(self.read(c, len(cie), ".eh_frame") == cie, "shared CIE")
        return dict(fde=f, lsda=ls, cie=c, personality=personality, fde_bytes=frame.hex(),
                    lsda_bytes=obj["lsda"], cie_bytes=cie.hex())

    def instruction(self, pc, off, op, prefix):
        ins = one(i for i in self.cs.disasm(self.text(pc), pc) if i.address == pc + off)
        require(ins.mnemonic == op and ins.op_str.startswith(prefix), "unexpected stride instruction")
        self.steps[hex(ins.address)] = [hex(pc), ins.bytes.hex(), op, ins.op_str]
        return ins.operands[-1].imm if ins.operands[-1].type == X86_OP_IMM else None

    def output_size(self, pc):
        def at(*args):
            return self.instruction(pc, *args)
        if len(self.text(pc)) == 421:
            require(at(0x24, "imul", "rdx, r12, ") == 200, "adapter source stride")
            size = at(0x56, "imul", "rsi, r12, ")
            at(0x81, "mov", "rdi, rsi")
            require(self.dyn[self.ref(pc, 0x84)] == 0x6355830 and
                    size == at(0x14A, "mov", "r8d, ") and self.ref(pc, 0x152) == 0x231E050,
                    "output allocation and reserve sizes")
            return size
        require(len(self.text(pc)) == 609 and self.dyn[self.ref(pc, 0x73)] == "memcpy",
                "copy adapter")
        size = at(0x97, "mov", "edx, ")
        at(0x9C, "mov", "rdi, r15")
        at(0xA4, "call", "rbx")
        require(size == at(0xA6, "add", "r14, ") == at(0xAD, "add", "r15, ") ==
                at(0x28, "imul", "rbp, rax, "), "output copy and steps")
        return size

    def incoming_sizes(self):
        rows, _ = self.archive(PRODUCERS)
        sites, families = {}, {}
        for caller in sorted(rows):
            obj = self.witness(PRODUCERS, caller)
            refs = self.disjoint_fields(obj, caller)
            writer = self.ref(caller, 0x53F)
            require(writer in SUBJECTS and writer == refs[0x540], "writer call")
            require(self.location(self.ref(caller, 0x530)) ==
                    (b"info_server/src/save_l4_snapshots.rs", 51, 45), "producer location")
            adapter = one({self.ref(caller, off) for off in (0x1D7, 0x1F2, 0x286)})
            stride = self.output_size(adapter)
            require(stride in STRIDES and families.setdefault(writer, stride) == stride,
                    "producer disagreement")
            sites[hex(caller + 0x53F)] = [caller, adapter, writer, stride]
        inbound = self.incoming(SUBJECTS)
        require(len(sites) == 4 and set(families.values()) == STRIDES and
                all(len(edges) == 2 and all(sites[k][2] == pc for k in edges)
                    for pc, edges in inbound.items()), "unexpected visible caller")
        return sites, families

    def call(self, pc, fields, off):
        dest = self.ref(pc, off - 1)
        mnemonic = "jmp" if off in (39, 41) else "call"  # pretty side and plain-order tail calls
        require(self.edges[hex(pc + off - 1)][2] == mnemonic and fields[off] == dest,
                "wrong call or tail-call field")
        return dest

    def book(self, book, branch):
        # Offsets are compiler fields in the independent L4 snapshot probe.
        a, b, items, side_a, side_b = {
            "pretty": (39, 193, 290, 232, 437),
            "map": (55, 217, 282, 194, 226),
            "array": (67, 222, 326, 193, 225),
        }[branch]
        fields = self.disjoint_fields(self.witness(BOOKS, book), book)
        side = one({self.call(book, fields, k) for k in (a, b)})
        pair = self.disjoint_fields(self.witness(BOOKS, side), side)
        seq = one({self.call(book, fields, items), self.call(side, pair, side_a),
                   self.call(side, pair, side_b)})
        if branch == "pretty":
            stride = self.instruction(seq, 0x5C, "imul", "rax, r13, ")
            step = self.instruction(seq, 0x17D, "add", "r14, ")
            row = self.ref(seq, 0x16F)
            order_field = 41
        else:
            stride = self.instruction(seq, 0x21, "imul", "rbp, rdx, ")
            step = self.instruction(seq, 0x10C, "add", "r12, ")
            row = one({self.ref(seq, 0xC3), self.ref(seq, 0xF9)})
            order_field = 27
        require(stride == step and stride in STRIDES, "row stride")
        order = self.call(row, self.disjoint_fields(self.witness(BOOKS, row), row), order_field)
        return dict(book=book, side=side, sequence=seq, row=row, order=order, stride=stride)

    def collectors(self, typed):
        # Select only the emitted 1,424-byte shape, without any destination list.
        rows, blob = self.archive(RMP)
        source = [r for r in rows.values() if r["end"] - r["start"] == 1424]
        off, sha = one({(r["source_offset"], r["source_body_sha256"]) for r in source})
        raw = blob[off:off + 1424]
        require(digest(raw) == sha, "RMP compiler object")
        fields = one({tuple((f["offset"], f["kind"], f["addend"], "")
                            for f in r["relocations"]) for r in source})
        rmp = dict(body=raw.hex(), fields=fields, symbol="rmp_serde::collect_seq")
        results = {}
        for kind, obj in [("json", typed["168"]["json"]), ("rmp", rmp)]:
            by_size = {}
            for pc in self.matches(obj):
                values = self.disjoint_fields(obj, pc)
                if kind == "json":
                    routes = [self.book(self.call(pc, values, 1022), "pretty")]
                else:
                    routes = [self.book(self.call(pc, values, 736), "map"),
                              self.book(self.call(pc, values, 876), "array")]
                stride = one({r["stride"] for r in routes})
                require(stride not in by_size, "ambiguous collector for row stride")
                by_size[stride] = dict(pc=pc, compiler_sha256=digest(body(obj)), chains=routes)
            require(set(by_size) == STRIDES, "missing collector")
            results[kind] = by_size
        return results

    def common(self, shapes):
        result, witnesses = {}, {}
        for name in ("plain80", "pair80"):
            obj = shapes[name]
            pc = one(self.matches(obj))
            require(obj["object"] == shapes["plain96"]["object"], "same CGU")
            values = self.disjoint_fields(obj, pc)
            instructions(self, obj, pc, self.text(pc))
            symbols = {}
            for off, _, _, sym in obj["fields"]:
                require(symbols.setdefault(sym, values[off]) == values[off], "inconsistent symbol")
            result[name] = {o: symbols[s] for o, _, _, s in shapes["plain96"]["fields"] if s in symbols}
            witnesses[name] = pc
        bases = result["plain80"]
        require(result["pair80"] == bases and len(bases) == 15, "two disjoint common bindings")
        for off, kind, _, _ in shapes["plain96"]["fields"]:
            if kind == 9:
                require(self.got(self.dyn[bases[off]]) == bases[off], "GOT identity")
            if kind == 2:
                literal = datum(shapes["plain96"], off)
                require(self.read(bases[off], len(literal)) == literal, "literal")
        require(bases[1177] == self.resume(), "resume PLT")
        return witnesses, bases, {hex(at): self.dyn[at] for at in set(bases.values()) if at in self.dyn}


def predict(n, shapes, typed):
    witnesses, common, slots = n.common(shapes)
    callers, sizes = n.incoming_sizes()
    choices = n.collectors(typed)
    template = shapes["plain96"]
    placed, assignments = {}, {}
    for pc in SUBJECTS:
        stride = sizes[pc]
        bases = dict(common)
        bases[JSON], bases[MSG] = (choices[k][stride]["pc"] for k in ("json", "rmp"))
        bases = dict(sorted(bases.items()))
        require(len(bases) == 17, "complete assignment")
        raw = apply(template, pc, bases.values())
        refs = instructions(n, template, pc, raw)
        require(bases == {o: a[-1] for o, a in refs.items()}, "predicted operand decoding")
        assignments[pc] = dict(bases=bases, instructions=refs, stride=stride, unwind=n.unwind(pc))
        placed[pc] = raw
    return placed, dict(witnesses=witnesses, slots=slots, callers=callers, choices=choices, routes=assignments,
                        frame_brackets=n.bounds, instructions=n.steps, edges=n.edges, sources=n.trace)


def compare(target, shapes, predictions, placed):
    template = shapes["plain96"]
    records = []
    with target.open("rb") as stream:
        require(digest(stream.read()) == SHA, "comparison digest")
        elf = ELFFile(stream)
        sections = {}
        for name in (".text", ".eh_frame_hdr", ".eh_frame", ".gcc_except_table"):
            s = elf.get_section_by_name(name)
            sections[name] = s["sh_addr"], s.data()
        head, index = sections[".eh_frame_hdr"]
        fdes = {head + pc: head + rec for pc, rec in struct.iter_unpack("<ii", index[12:])}
        base, text = sections[".text"]
        for idx, pc in enumerate(SUBJECTS):
            raw = text[pc - base:pc - base + 1181]
            require(placed[pc] == raw, "unmasked comparison")
            out = predictions["routes"][pc]
            frame = out["unwind"]
            require(fdes[pc] == frame["fde"], "exact FDE address")
            for key, section in (("fde", ".eh_frame"), ("lsda", ".gcc_except_table")):
                at, data = sections[section]
                i = frame[key] - at
                emitted = bytes.fromhex(frame[key + "_bytes"])
                require(data[i:i + len(emitted)] == emitted, "exact " + key)
            bases = out["bases"]
            for off in bases:
                bad = dict(bases)
                bad[off] += 1
                require(apply(template, pc, bad.values()) != raw, "missed operand mutation")
            other = predictions["routes"][SUBJECTS[1 - idx]]["bases"]
            failed = {}
            for name, swapped in [("json", (JSON,)), ("rmp", (MSG,)), ("both", (JSON, MSG))]:
                trial = apply(template, pc, (other[o] if o in swapped else v for o, v in bases.items()))
                diff = [i for i, (x, y) in enumerate(zip(raw, trial, strict=True)) if x != y]
                require(diff and all(any(o <= i < o + 4 for o in swapped) for i in diff), "wrong swap")
                failed[name] = diff
            wrong_stride = gaps(shapes["plain80"], raw)
            require(wrong_stride, "wrong map width agrees")
            records.append(dict(id=f"node115-fp-collection-state-writer-{pc:x}", start=pc, end=pc + len(raw),
                                source_offset=idx * len(raw), source_length=len(raw), equal_after=len(raw),
                                target_body_sha256=digest(raw), source_body_sha256=digest(placed[pc]),
                                original_body_sha256=digest(body(template)), predicted_fields=len(bases),
                                equal_before=sum(a == b for a, b in zip(raw, body(template), strict=True)),
                                outside_fields=len(raw) - 4 * len(bases), swaps=failed,
                                plus_one_rejected=len(bases), wrong_map_width_nonfield=wrong_stride))
    return records


def run():
    inputs = {}
    for folder, names in [(READERS, ("image.py", "objects.py")),
                          (COMPILER, ("compiler.py", "predict.py", "objects.json", "typed.json"))]:
        for file in names:
            inputs[folder + "/" + file] = digest((WORK / folder / file).read_bytes())
    shapes, typed = [json.loads((WORK / COMPILER / name).read_text())
                     for name in ("objects.json", "typed.json")]
    check_graph(shapes)
    check_typed(typed)
    if args.rebuilt:
        for name in ("objects.json", "typed.json", "layout.json", "links.json"):
            require((args.rebuilt / name).read_bytes() == (WORK / COMPILER / name).read_bytes(),
                    "inconsistent fresh compiler or link output")
        print("Rebuilt original, typed, layout and linked evidence matches byte-for-byte")
    for model in typed.values():
        require(model["plain"]["body"] == shapes["plain96"]["body"] and
                [v[:3] for v in model["plain"]["fields"]] == [v[:3] for v in shapes["plain96"]["fields"]],
                "typed plain writer")
    for fill in (0, 0xCC):
        excluded = Disjoint(WORK, TARGET, shapes, fill)
        placed, proof = predict(excluded, shapes, typed)
        proof["inputs_sha256"] = inputs | excluded.inputs
        del excluded
        blob = b"".join(placed[p] for p in SUBJECTS)
        current = digest(blob), digest(json.dumps(proof, sort_keys=True).encode())
        print(f"Redaction {fill:#04x}, four functions plus FDEs and LSDAs. Prediction {current[0]}")
        if fill:
            require(current == previous, "redaction dependence")
        previous = current
    records = compare(TARGET, shapes, proof, placed)
    report = dict(target_sha256=SHA, records=records, proof=proof)
    payload = (json.dumps(report, sort_keys=True, indent=2) + "\n").encode()
    for name, content in (("placed.bin", blob), ("records.json", payload)):
        if args.emit:
            (HERE / name).write_bytes(content)
        else:
            require((HERE / name).read_bytes() == content, "packet changed " + name)
    for r in records:
        route = proof["routes"][r["start"]]
        print(f'{r["start"]:#x}, row stride {route["stride"]}, JSON {route["bases"][JSON]:#x}, '
              f'MessagePack {route["bases"][MSG]:#x}, raw {r["equal_before"]}, placed {r["equal_after"]}')
        print(f'  Swaps {r["swaps"]}, wrong map stride {r["wrong_map_width_nonfield"]} nonfield differences')
    print("Verified 2,362 text bytes with 34 predicted operands, 168 FDE, 80 LSDA and 32 shared CIE bytes")
    print("Rejected all 34 individual +1 mutations, four caller edges and six encoder chains agree")


if __name__ == "__main__":
    run()
