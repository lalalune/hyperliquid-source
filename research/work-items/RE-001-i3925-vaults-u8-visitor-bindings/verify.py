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
        print("witnesses", " ".join(f"{r['start']:#x}->{s[0]:#x}" for r, s in zip(siblings, refs)))
        print(f"Expected={vt:#x}->{method:#x} invalid_length={length:#x} "
              f"value.rs:1096:17={location:#x} slot={slot:#x}->{self.rel[slot]:#x}")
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
              f"{len(literals)}x {addr:#x}={value.decode()} reader={reader:#x}")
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
              f"{value.decode()}={chosen:#x} vtable={vt:#x}->{method:#x} shared_sink={sink:#x}")
        return chosen

    def predict(self, rows):
        groups = {name: group(rows, name) for name in VAULTS + NEIGHBORS}
        options = {}
        for name in VAULTS:
            options[name] = sorted(a for a in self.rel if self.descriptor(a, label(name).encode()))
            require(len(options[name]) == 5, "all string descriptors")
            print(name, "candidates", *(hex(a) for a in options[name]))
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
                      *(f"{offset}:{role}={refs[role]:#x}" for offset, role in zip(ops, ROLES[k])))
                plans.append((address, body, bytes(predicted), tuple(ops), bytes(prior)))
        return plans


EXPECTED_OFFLINE_LOG_EXACT = ['Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'Ownership candidates 0x641cf50 0x64200a8 0x64625e0 0x647b398 0x64979a8', 'ParentVaultState candidates 0x641f170 0x6422228 0x6464750 0x647d4e0 0x6499b78', 'witnesses 0x1802580->0x641d030 0x1803930->0x641d090 0x184f030->0x641f1b0 0x184fbd0->0x641f1e0', 'Expected=0x641ce90->0x5c4f180 invalid_length=0x17fbb40 value.rs:1096:17=0x642e2b8 slot=0x64df520->0x1681da0', 'reader=0x1c46fa0 call=0x1c47cd8->0x17fdca0 2x 0x5f1876=Ntl reader=0x17d4770', 'reader=0x1935380 call=0x1935f9a->0x184e180 4x 0x5f209b=UsdcNtl reader=0x17cd340', 'byte callers 0x17fa99b 0x17faa09 0x1814f09 Ntl=0x25dec70 vtable=0x6432030->0x25eba00 shared_sink=0x18be120', 'byte callers 0x1805253 0x1868066 0x18680db UsdcNtl=0x25e0820 vtable=0x64325d0->0x25eb920 shared_sink=0x18be120', 'Ownership 0x17fdca0 FDE=0xcd3424 26:d=0x641cf50 33:v=0x641ce90 46:l=0x17fbb40 76:d=0x641cf50 83:v=0x641ce90 99:l=0x17fbb40 124:a=0x25dec70 209:p=0x642e2b8 215:g=0x64df520', 'ParentVaultState 0x184e180 FDE=0xcd87a0 31:d=0x641f170 38:v=0x641ce90 56:l=0x17fbb40 87:a=0x25e0820 160:d=0x641f170 167:v=0x641ce90 177:l=0x17fbb40 204:a=0x25e0820 238:p=0x642e2b8 244:g=0x64df520', 'witnesses 0x2f86b60->0x64626c0 0x2f880f0->0x6462730 0x2fd5d00->0x6464790 0x2fd6830->0x64647c0', 'Expected=0x64624d0->0x5c4f180 invalid_length=0x2f7fe90 value.rs:1096:17=0x6473f88 slot=0x64df520->0x1681da0', 'reader=0x332a1f0 call=0x332af28->0x2f81d60 2x 0x7db4bb=Ntl reader=0x2f65340', 'reader=0x31a1270 call=0x31a1e8a->0x2fd4b40 4x 0x7db4cd=UsdcNtl reader=0x2f59a60', 'byte callers 0x2f7eceb 0x2f7ed59 0x2fa06a9 Ntl=0x46a6d00 vtable=0x6490e30->0x46de1b0 shared_sink=0x3046740', 'byte callers 0x2f89ae3 0x2fef956 0x2fef9cb UsdcNtl=0x46a8810 vtable=0x6491250->0x46dd970 shared_sink=0x3046740', 'Ownership 0x2f81d60 FDE=0xda8ab8 26:d=0x64625e0 33:v=0x64624d0 46:l=0x2f7fe90 76:d=0x64625e0 83:v=0x64624d0 99:l=0x2f7fe90 124:a=0x46a6d00 209:p=0x6473f88 215:g=0x64df520', 'ParentVaultState 0x2fd4b40 FDE=0xdadcc4 31:d=0x6464750 38:v=0x64624d0 56:l=0x2f7fe90 87:a=0x46a8810 160:d=0x6464750 167:v=0x64624d0 177:l=0x2f7fe90 204:a=0x46a8810 238:p=0x6473f88 244:g=0x64df520', 'witnesses 0x47d99a0->0x6497a88 0x47dacb0->0x6497ae8 0x4826980->0x6499bb8 0x4827440->0x6499be8', 'Expected=0x64978f8->0x5c4f180 invalid_length=0x47d2d20 value.rs:1096:17=0x649cef8 slot=0x64df520->0x1681da0', 'reader=0x4bc4210 call=0x4bc4f48->0x47d4bf0 2x 0x91b7bd=Ntl reader=0x479a870', 'reader=0x4903120 call=0x4903d3a->0x48257c0 4x 0x91bfdb=UsdcNtl reader=0x47acc80', 'byte callers 0x47d1a6b 0x47d1ad9 0x47f19e9 Ntl=0x50bee00 vtable=0x64a0460->0x50d8d10 shared_sink=0x4892290', 'byte callers 0x47dc703 0x483cb26 0x483cb9b UsdcNtl=0x50bf6e0 vtable=0x64a08e0->0x50d8e70 shared_sink=0x4892290', 'Ownership 0x47d4bf0 FDE=0xf02d4c 26:d=0x64979a8 33:v=0x64978f8 46:l=0x47d2d20 76:d=0x64979a8 83:v=0x64978f8 99:l=0x47d2d20 124:a=0x50bee00 209:p=0x649cef8 215:g=0x64df520', 'ParentVaultState 0x48257c0 FDE=0xf08028 31:d=0x6499b78 38:v=0x64978f8 56:l=0x47d2d20 87:a=0x50bf6e0 160:d=0x6499b78 167:v=0x64978f8 177:l=0x47d2d20 204:a=0x50bf6e0 238:p=0x649cef8 244:g=0x64df520', 'frozen predicted bodies 10d4a2c96607600033b267ad2bd08ff81a08aabab96b9805ce703582124e148b', 'initial UsdcNtl hypothesis a43022fda2c8b42b9a5f95a4851dc19aeb58d01a32d3699d722c0ad16d0037b9', 'initial UsdcNtl hypothesis 0x17fdca0 differences=[124, 125]', '0x17fdca0 bytes=219 original_differences=[26, 27, 28, 29, 33, 34, 35, 36, 46, 47, 48, 49, 76, 77, 78, 79, 83, 84, 85, 86, 99, 100, 101, 102, 124, 125, 126, 209, 210, 211, 212, 215, 216, 217, 218] after=[]', 'predicted d699ce61b43aba6ec46f2c3c2b7030c7e8cc4976deccca383090b10f11c5fa92 target d699ce61b43aba6ec46f2c3c2b7030c7e8cc4976deccca383090b10f11c5fa92', 'initial UsdcNtl hypothesis 0x184e180 differences=[]', '0x184e180 bytes=248 original_differences=[31, 32, 33, 34, 38, 39, 40, 41, 56, 57, 58, 59, 87, 88, 89, 160, 161, 162, 163, 167, 168, 169, 170, 177, 178, 179, 180, 204, 205, 206, 238, 240, 241, 244, 245, 246, 247] after=[]', 'predicted 61e3a866c08ff1048192b09ad4f889fac9d2516a66d43be65e34181a8fd346d9 target 61e3a866c08ff1048192b09ad4f889fac9d2516a66d43be65e34181a8fd346d9', 'initial UsdcNtl hypothesis 0x2f81d60 differences=[124, 125]', '0x2f81d60 bytes=219 original_differences=[26, 27, 28, 29, 33, 34, 35, 36, 46, 47, 48, 49, 76, 77, 78, 79, 83, 84, 85, 86, 99, 100, 101, 102, 124, 125, 126, 127, 209, 210, 211, 212, 215, 216, 217, 218] after=[]', 'predicted 92237641d807c5e9ad26f245f0f8d234bcbe549be55a363bf2e4a41986852e63 target 92237641d807c5e9ad26f245f0f8d234bcbe549be55a363bf2e4a41986852e63', 'initial UsdcNtl hypothesis 0x2fd4b40 differences=[]', '0x2fd4b40 bytes=248 original_differences=[31, 32, 33, 34, 38, 39, 40, 41, 56, 57, 58, 59, 87, 88, 89, 90, 160, 161, 162, 163, 167, 168, 169, 170, 177, 178, 179, 180, 205, 206, 207, 238, 239, 240, 241, 244, 245, 246, 247] after=[]', 'predicted 20f4ad675292c1347f13987d0b8ab1307a7404e0bed503dde203c9c2de8d0d34 target 20f4ad675292c1347f13987d0b8ab1307a7404e0bed503dde203c9c2de8d0d34', 'initial UsdcNtl hypothesis 0x47d4bf0 differences=[124, 125]', '0x47d4bf0 bytes=219 original_differences=[26, 27, 28, 29, 33, 34, 35, 36, 46, 47, 48, 49, 76, 77, 78, 79, 83, 84, 85, 86, 99, 100, 101, 102, 124, 125, 126, 209, 210, 211, 212, 215, 216, 217, 218] after=[]', 'predicted c442683d98ce3da5fd54b0e39799d4bd94555aee13d0841c6804d2603b362b78 target c442683d98ce3da5fd54b0e39799d4bd94555aee13d0841c6804d2603b362b78', 'initial UsdcNtl hypothesis 0x48257c0 differences=[]', '0x48257c0 bytes=248 original_differences=[31, 32, 33, 34, 38, 39, 40, 41, 56, 57, 58, 59, 87, 88, 89, 160, 161, 162, 163, 167, 168, 169, 170, 177, 178, 179, 180, 204, 205, 206, 238, 239, 240, 241, 244, 245, 246, 247] after=[]', 'predicted a2529cc33739782e1824f1287ec9e577ffdfe197e0abee472f524ed260f17ca0 target a2529cc33739782e1824f1287ec9e577ffdfe197e0abee472f524ed260f17ca0', 'bytes=1401 unplaced_diff=220 predicted_diff=0 shifted_rejected=57']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    binary = checked(Path("artifacts/node/115/hl-node"), NODE)
    print("Linux x86-64 #115", NODE)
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
    print("frozen predicted bodies", digest(b"".join(p for a, _, p, _, _ in plans)))
    print("initial UsdcNtl hypothesis", digest(b"".join(v for _, _, _, _, v in plans)))
    total = errors = controls = 0
    for a, body, predicted, fields, prior in plans:
        actual = binary[a-base:a-base+len(body)]
        require(digest(actual) == targets[a]["target_body_sha256"], "target hash")
        before = [i for i, pair in enumerate(zip(body, actual)) if pair[0] != pair[1]]
        after = [i for i, pair in enumerate(zip(predicted, actual)) if pair[0] != pair[1]]
        wrong = [i for i, pair in enumerate(zip(prior, actual)) if pair[0] != pair[1]]
        require(wrong == ([124, 125] if len(body) == 219 else []), "initial control")
        print(f"initial UsdcNtl hypothesis {a:#x} differences={wrong}")
        total += len(before)
        errors += len(after)
        print(f"{a:#x} bytes={len(body)} original_differences={before} after={after}")
        print("predicted", digest(predicted), "target", digest(actual))
        for offset in fields:
            mutated = bytearray(predicted)
            struct.pack_into("<i", mutated, offset, pc(predicted, a, offset) + 8 - 4 - (a+offset))
            require(mutated != actual, "shifted reference accepted")
            controls += 1
    print(f"bytes=1401 unplaced_diff={total} predicted_diff={errors} shifted_rejected={controls}")
    require(total == 220 and errors == 0 and controls == 57, "unresolved link or missing negative control")


if __name__ == "__main__":
    main()
