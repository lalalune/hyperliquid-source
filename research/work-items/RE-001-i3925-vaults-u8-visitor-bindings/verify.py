"""Rebuild six vault SeqDeU8 link maps with the six .text spans unavailable."""
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import struct
import sys

import capstone as cs
from elftools.elf.elffile import ELFFile

sys.path.insert(0, str(Path.cwd() / "tools"))
from fde_extents import eh_frame_records

NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CENSUS = Path("research/work-items/RE-005-node115-wave20-serde-core-census")
INDEX = "89e143bcd3663098a42f70409ed5098a4fd8f2f2fc17d9235c907a8ff40003bf"
BODIES = "a7ff5ed3ca593663baeb739fec7d91440eebac70acd92a8df9e71bee3f8cd458"
VAULTS = ("Ownership", "ParentVaultState")
NEIGHBORS = ("Hip3DeployerFee", "MmFees", "ValidatorHardPolicy", "TotalWithdrawal")
CALLERS = ((0x1805200, 0x1868010), (0x2F89A90, 0x2FEF900), (0x47DC6B0, 0x483CAD0))
FIELDS = (
    (26, 33, 46, 76, 83, 99, 124, 209, 215),
    (31, 38, 56, 87, 160, 167, 177, 204, 238, 244),
)
ROLES = ("dvldvlapg", "dvladvlapg")
OP = {"d": ("488d15", 2), "v": ("488d0d", 2), "p": ("488d3d", 2),
      "g": ("ff15", 9), "l": ("e9", 4), "a": ("e8", 4)}


def require(test, why):
    if not test:
        raise ValueError(why)


def digest(data):
    return sha256(data).hexdigest()


def checked(path, expected):
    data = path.read_bytes()
    require(digest(data) == expected, str(path))
    return data


def one(values):
    values = set(values)
    require(len(values) == 1, ("disagreement", values))
    return values.pop()


def pc(body, start, offset):
    return start + offset + 4 + struct.unpack_from("<i", body, offset)[0]


def label(key):
    return f"struct {key} with 2 elements"


def group(rows, key):
    found = sorted((r for r in rows if r.get("target_anchor") == label(key)),
                   key=lambda r: r["start"])
    require(len(found) == 3, key)
    return found


def decode(body, address):
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    instructions = list(md.disasm(body, address))
    require(sum(i.size for i in instructions) == len(body), hex(address))
    return {i.address - address: i for i in instructions}


def field_ops(row, body):
    # Start from the compiler relocations, checking the instruction boundaries.
    code = decode(body, row["start"])
    result = {}
    for relocation in row["relocations"]:
        offset = relocation["offset"]
        require(relocation["addend"] == -4 and relocation["width"] == 4 and
                body[offset:offset+4] == bytes(4), ("placeholder", offset))
        candidate = one((k, name) for k, (prefix, kind) in OP.items()
                        for name in [offset - len(bytes.fromhex(prefix))]
                        if name in code and code[name].size == offset + 4 - name
                        and relocation["kind"] == kind
                        and body[name:offset] == bytes.fromhex(prefix))
        require(offset not in result, "duplicate field")
        result[offset] = candidate[0]
    return result


class Witnesses:
    def __init__(self, masked, held, source):
        self.held = held
        self.source = source
        elf = ELFFile(BytesIO(masked))
        for key in (".text", ".rodata", ".data.rel.ro", ".got"):
            section = elf.get_section_by_name(key)
            setattr(self, key[1:].replace(".", "_"), (section["sh_addr"], section.data()))
        relocations = elf.get_section_by_name(".rela.dyn").data()
        self.rel = {a: c for a, b, c in struct.iter_unpack("<QQq", relocations) if b == 8}
        self.frames = {}
        for row in eh_frame_records(masked)[1]:
            start = row["start"]
            require(start not in self.frames, "duplicate FDE start")
            self.frames[start] = row
        for a, b in held:
            require(self.frames[a]["end"] == b and self.read(self.text, a, b-a) == bytes(b-a),
                    ("held extent", hex(a)))

    @staticmethod
    def read(section, address, size):
        base, data = section
        i = address - base
        require(0 <= i <= i+size <= len(data), (hex(address), size))
        return data[i:i+size]

    def code(self, address, size=None):
        end = self.frames[address]["end"]
        require(size is None or address + size == end, ("extent", hex(address), end-address))
        require(all(end <= a or address >= b for a, b in self.held), "held-out read")
        return self.read(self.text, address, end-address)

    def descriptor(self, address, value):
        literal = self.rel.get(address)
        base, data = self.data_rel_ro
        text, raw = self.rodata
        if literal is None or not base <= address <= base+len(data)-16:
            return False
        if not text <= literal <= text+len(raw)-len(value):
            return False
        return (self.read(self.data_rel_ro, address+8, 8) == struct.pack("<Q", len(value))
                and self.read(self.rodata, literal, len(value)) == value)

    def inputs(self, row):
        i, size = row["source_offset"], row["bytes"]
        body = self.source[i:i+size]
        require(len(body) == size and digest(body) == row["source_body_sha256"], "source")
        return body, field_ops(row, body)

    def sibling(self, row):
        a = row["start"]
        actual = self.code(a, row["bytes"])
        require(digest(actual) == row["target_body_sha256"], "sibling")
        source, ops = self.inputs(row)
        # An error edge directly follows each name/Expected pair. Other calls
        # (including newtype-specific errors) are deliberately excluded.
        ordered = list(ops)
        observed = {i: pc(actual, a, i) for i in ordered}
        same = bytearray(actual)
        for offset in ops:
            same[offset:offset+4] = bytes(4)
        require(same == source, "sibling non-relocation mismatch")
        names = [k for k, i in enumerate(ordered) if ops[i] == "d"]
        require(len(names) == 2, "two names")
        for k in names:
            require(ops[ordered[k+1]] == "v" and ops[ordered[k+2]] in "la", "sequence")
        first = [one(observed[ordered[k+n]] for k in names) for n in range(3)]
        require(self.descriptor(first[0], row["target_anchor"].encode()), "sibling anchor")
        final = [one(observed[i] for i in ops if ops[i] == role) for role in "pg"]
        return first + final

    def common(self, siblings):
        refs = [self.sibling(row) for row in siblings]
        vt, length, location, slot = (one(values) for values in list(zip(*refs))[1:])
        require(self.read(self.data_rel_ro, vt, 24) == struct.pack("<QQQ", 0, 16, 8),
                "Expected size and alignment")
        method = self.rel[vt+24]
        require(self.code(method, 23) == bytes.fromhex(
            "488b07 488b5708 488b3e 488b4e08 488b4918 4889c6 ffe1"), "Expected method")
        error = self.code(length, 93)
        fmt = b"\x0finvalid length \xc0\x0b, expected \xc0\x00"
        require(error[67:70] == b"\x48\x8d\x35" and error[79] == 0xe8 and
                self.read(self.rodata, pc(error, length, 70), len(fmt)) == fmt,
                "invalid_length")
        path = self.rel[location]
        size, line, column = struct.unpack("<QII", self.read(self.data_rel_ro, location+8, 16))
        require(self.read(self.rodata, path, size).endswith(b"/serde_core/src/de/value.rs")
                and (line, column) == (1096, 17), "panic source")
        self.read(self.got, slot, 8)
        self.code(self.rel[slot], 25)
        print("witnesses", " ".join(f"{r['start']:#x}->{s[0]:#x}" for r, s in zip(siblings, refs)), flush=True)
        print(f"Expected={vt:#x}->{method:#x} invalid_length={length:#x} "
              f"value.rs:1096:17={location:#x} slot={slot:#x}->{self.rel[slot]:#x}", flush=True)
        return [s[0] for s in refs], dict(v=vt, l=length, p=location, g=slot), pc(error, length, 80)


    def quantity(self, band, k, visitor):
        # Reader addresses and name-field offsets from RE-010-i3925-vaults-ntl-json.
        readers = ((0x1c46fa0, 0x332a1f0, 0x4bc4210), (0x1935380, 0x31a1270, 0x4903120))
        address = readers[k][band]
        body = self.code(address, (5452, 4707)[k])
        ins = decode(body, address)
        site = (0xd38, 0xc1a)[k]
        require(ins[site].mnemonic == "call" and ins[site].operands[0].imm == visitor,
                "reader to byte visitor")
        literals, callees = [], []
        for offset in ((627, 4262), (579, 1998, 2113, 2162))[k]:
            require(offset-3 in ins and body[offset-3:offset] == bytes.fromhex("488d15"),
                    "reader name load")
            direct = body[offset+4] == 0xe8
            size = offset - 14 if direct else offset + 7
            call = offset + 4 if direct else offset + 15
            require(size in ins and body[size] == 0xb9 and ins[call].mnemonic == "call",
                    "newtype name length and call")
            n = struct.unpack_from("<I", body, size+1)[0]
            literals.append((pc(body, address, offset), n))
            callees.append(ins[call].operands[0].imm)
        addr, size = one(literals)
        value = self.read(self.rodata, addr, size)
        require(value == (b"Ntl", b"UsdcNtl")[k], "reader newtype")
        reader = one(callees)
        self.code(reader)
        print(f"reader={address:#x} call={address+site:#x}->{visitor:#x} "
              f"{len(literals)}x {addr:#x}={value.decode()} reader={reader:#x}", flush=True)
        return value

    def amount(self, band, sink, value):
        # Each direct call consumes [r14] as a byte and supplies stack space at +8.
        edges = []
        if value == b"Ntl":
            callers = ((0x17fa950, 0x1814e50), (0x2f7eca0, 0x2fa05f0), (0x47d1a20, 0x47f1930))
            witnesses = zip(callers[band], (230, 230), ((0x4b, 0xb9), (0xb9,)))
        else:
            witnesses = zip(CALLERS[band], (370, 256), ((0x53,), (0x56, 0xcb)))
        for a, n, sites in witnesses:
            body = self.code(a, n)
            ins = decode(body, a)
            for i in sites:
                require(all(j in ins for j in (i-9, i-5, i)) and
                        body[i-9:i+1] == bytes.fromhex("410fb636 488d7c2408 e8"), "u8 call")
                edges.append((a+i, pc(body, a, i+1)))
        chosen = one(edge[1] for edge in edges)
        b = self.code(chosen, 114)
        fmt = b"\x0einvalid type: \xc0\x0b, expected \xc0\x00"
        require(b[:12] == bytes.fromhex("534883ec504889fb400fb6c6") and
                b[32:35] == b"\x48\x8d\x05" and b[88:91] == b"\x48\x8d\x35" and
                b[100] == 0xe8 and pc(b, chosen, 101) == sink and
                self.read(self.rodata, pc(b, chosen, 91), len(fmt)) == fmt, "type error")
        vt = pc(b, chosen, 35)
        require(self.read(self.data_rel_ro, vt, 24) == struct.pack("<QQQ", 0, 0, 1), "ZST")
        method = self.rel[vt+24]
        m = self.code(method, 25)
        text = b"tuple struct " + value
        require(m[:14] == bytes.fromhex("488b3e 488b4608 488b4018 488d35") and
                m[18:] == b"\xba" + struct.pack("<I", len(text)) + b"\xff\xe0" and
                self.read(self.rodata, pc(m, method, 14), len(text)) == text,
                "newtype expecting")
        print("byte callers", *(hex(a) for a, _ in edges),
              f"{value.decode()}={chosen:#x} vtable={vt:#x}->{method:#x} shared_sink={sink:#x}", flush=True)
        return chosen

    def predict(self, rows):
        groups = {name: group(rows, name) for name in VAULTS + NEIGHBORS}
        options = {}
        for name in VAULTS:
            options[name] = sorted(a for a in self.rel if self.descriptor(a, label(name).encode()))
            require(len(options[name]) == 5, "all string descriptors")
            print(name, "candidates", *(hex(a) for a in options[name]), flush=True)
        plans = []
        for band in range(3):
            siblings = [groups[name][band] for name in NEIGHBORS]
            anchors, shared, sink = self.common(siblings)
            quantities = [self.quantity(band, k, groups[name][band]["start"])
                          for k, name in enumerate(VAULTS)]
            amounts = [self.amount(band, sink, value) for value in quantities]
            for k, name in enumerate(VAULTS):
                row = groups[name][band]
                address = row["start"]
                body, ops = self.inputs(row)
                require(tuple(ops) == FIELDS[k], "shape")
                selected = one(a for witness in anchors[2*k:2*k+2] for a in options[name]
                               if abs(witness-a) == min(abs(witness-t) for t in options[name]))
                refs = dict(d=selected, a=amounts[k], **shared)
                predicted = bytearray(body)
                for offset, role in zip(ops, ROLES[k], strict=True):
                    # The second ParentVaultState length edge returns to this frame.
                    opcode = "a" if k == 1 and offset == 177 else role
                    require(ops[offset] == opcode, ("field instruction", offset))
                    struct.pack_into("<i", predicted, offset, refs[role] - 4 - (address+offset))
                prior = bytearray(predicted)
                if k == 0:
                    struct.pack_into("<i", prior, 124, amounts[1] - 4 - (address+124))
                print(f"{name} {address:#x} FDE={self.frames[address]['fde']:#x}",
                      *(f"{offset}:{role}={refs[role]:#x}" for offset, role in zip(ops, ROLES[k])), flush=True)
                plans.append((address, body, bytes(predicted), tuple(ops), bytes(prior)))
        return plans


def main():
    binary = checked(Path("artifacts/node/115/hl-node"), NODE)
    print("Linux x86-64 #115", NODE, flush=True)
    rows = json.loads(checked(CENSUS / "windows.json", INDEX))["records"]
    bodies = checked(CENSUS / "bodies.bin", BODIES)
    targets = {r["start"]: r for name in VAULTS for r in group(rows, name)}
    held = sorted((a, r["end"]) for a, r in targets.items())
    require(len(held) == 6 and sum(b-a for a, b in held) == 1401, "six spans")
    text = ELFFile(BytesIO(binary)).get_section_by_name(".text")
    base = text["sh_addr"] - text["sh_offset"]
    masked = bytearray(binary)
    for a, b in held:
        masked[a-base:b-base] = bytes(b-a)
    plans = Witnesses(masked, held, bodies).predict(rows)
    require(sorted((a, a+len(p)) for a, _, p, _, _ in plans) == held, "plan coverage")
    print("frozen predicted bodies", digest(b"".join(p for a, _, p, _, _ in plans)), flush=True)
    print("initial UsdcNtl hypothesis", digest(b"".join(v for _, _, _, _, v in plans)), flush=True)
    total = errors = controls = 0
    for a, body, predicted, fields, prior in plans:
        actual = binary[a-base:a-base+len(body)]
        require(digest(actual) == targets[a]["target_body_sha256"], "target hash")
        before = [i for i, pair in enumerate(zip(body, actual)) if pair[0] != pair[1]]
        after = [i for i, pair in enumerate(zip(predicted, actual)) if pair[0] != pair[1]]
        wrong = [i for i, pair in enumerate(zip(prior, actual)) if pair[0] != pair[1]]
        require(wrong == ([124, 125] if len(body) == 219 else []), "initial control")
        print(f"initial UsdcNtl hypothesis {a:#x} differences={wrong}", flush=True)
        total += len(before)
        errors += len(after)
        print(f"{a:#x} bytes={len(body)} original_differences={before} after={after}", flush=True)
        print("predicted", digest(predicted), "target", digest(actual), flush=True)
        for offset in fields:
            mutated = bytearray(predicted)
            struct.pack_into("<i", mutated, offset, pc(predicted, a, offset) + 8 - 4 - (a+offset))
            require(mutated != actual, "shifted reference accepted")
            controls += 1
    print(f"bytes=1401 unplaced_diff={total} predicted_diff={errors} shifted_rejected={controls}", flush=True)
    require(total == 220 and errors == 0 and controls == 57, "unresolved link or missing negative control")


if __name__ == "__main__":
    main()
