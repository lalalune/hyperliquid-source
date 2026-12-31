"""Replay #115 Display through write_str/write_char on synthetic native records."""
import json
import re
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import action_wire_signing_digest_115 as model
import action_wire_error_display_115 as display

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
P, D = model.ACT, model.STR_AREA
F, V, SINK = P+0x300, P+0x400, 0x111122223333
DATA = "Asset-Δ".encode()
SIGN = 1 << 63


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


class Oracle:
    def __init__(self, image):
        self.image = image
        self.rig = model.Rig(image)
        machine = self.rig.m
        # Six digit-pair loops use the legacy PINSRW form outside the shared decoder.
        # The first register is the address base, the second the two-byte index.
        pins = {
            0x46dd685: ("66420fc4045f01", model.RDI, model.R11),
            0x46dce65: ("66420fc4045f01", model.RDI, model.R11),
            0x1689495: ("66420fc4045f01", model.RDI, model.R11),
            0x1688c78: ("66420fc4045901", model.RCX, model.R11),
            0x1688a88: ("66420fc4045801", model.RAX, model.R11),
            0x43042e7: ("66420fc4045001", model.RAX, model.R10),
        }
        for va, (raw, _, _) in pins.items():
            require(machine.read_code(va, 7).hex() == raw, "PINSRW at "+hex(va))
            machine.cache[va] = model.Insn(va, 7, "pinsrw")
        step = machine.step

        def local(row):
            if row.op != "pinsrw":
                return step(row)
            _, base, index = pins[row.va]
            word = machine.memory.read(machine.regs[base]+2*machine.regs[index], 2)
            machine.xmm[0] = (machine.xmm[0] & ~0xffff0000) | (word << 16)
            return row.next

        machine.step = local

    def render(self, record):
        rig, m = self.rig, self.rig.m
        require(len(record) == 112, "error record")
        for _ in range(60):
            rig.reset()
            out = bytearray()

            def sink(cpu):
                ptr, length = cpu.regs[model.RSI], cpu.regs[model.RDX]
                require(length < 4096, "write length")
                out.extend(cpu.memory.bytes_at(ptr, length))
                cpu.regs[model.RAX] = 0

            def char(cpu):
                out.extend(chr(cpu.regs[model.RSI] & 0xffffffff).encode())
                cpu.regs[model.RAX] = 0

            m.slots[SINK], m.slots[SINK+1] = sink, char
            mem = m.memory
            mem.put_bytes(P, record)
            mem.put_bytes(F, struct.pack("<QQQQ", P+0x500, V, 32, 0))
            mem.put_bytes(V, struct.pack("<5Q", 0, 0, 0, SINK, SINK+1))
            mem.put_bytes(D, DATA)
            try:
                result = m.run(0x46ef710, {model.RDI: P, model.RSI: F})
                require(result & 255 == 0, "formatter error")
                return out.decode()
            except model.Halt as exc:
                match = re.search(r"(?:unmodelled call to|unmodelled indirect call at 0x[0-9a-f]+ target) (0x[0-9a-f]+)", str(exc))
                if not match:
                    raise
                target = int(match[1], 16)
                self.image.exact_fde(target)
                rig.real_extra.add(target)
                rig.set_mode(True)
        raise ValueError("callee discovery")


def record(row):
    tag, _, kind, _, args = row
    data = bytearray(112)
    struct.pack_into("<H", data, 0, tag)
    if kind == "S":
        return data
    for formatter, (source, off) in args:
        if source in ("si", "va"):
            continue
        if formatter in (0x4228d20, 0x4228da0):
            data[off:off+20] = bytes(range(off, off+20))
        elif formatter in (0x44dbf70, 0x4228d60, 0x3d81950):
            struct.pack_into("<QQQ", data, off, len(DATA), D, len(DATA))
        elif formatter == 0x46dd7f0:
            struct.pack_into("<QQ", data, off, D, len(DATA))
        elif formatter == 0x41c6920:
            struct.pack_into("<Q", data, off, SIGN)
        elif formatter == 0x3d526f0:
            struct.pack_into("<III", data, off, (2026 << 13) + 0x1b, 3661, 123456789)
        elif formatter == 0x3c4cda0:
            struct.pack_into("<I4xQ", data, off, 1, 87)
        elif formatter in (0x46dd5e0, 0x4228de0):
            struct.pack_into("<I", data, off, 12345678)
        elif formatter in (0x44dbe80, 0x46dd7b0):
            struct.pack_into("<d", data, off, 12.625+off)
        elif formatter in (0x46dd620, 0x44dbf30, 0x38db4d0):
            struct.pack_into("<Q", data, off, (1 << 64)-off)
        elif formatter == 0x46dd820:
            data[off] = 255
        else:
            require(formatter in (0x41c68e0, 0x41c6910, 0x41c6930, 0x44dbec0, 0x44dbf20, 0x46dd780),
                    hex(formatter))
    return data


def changed(original, off, fmt, *values):
    data = bytearray(original)
    struct.pack_into("<"+fmt, data, off, *values)
    return data


def run(oracle, image):
    rows = display.build_model(display.Image(image.blob))
    base = [record(r) for r in rows]
    vectors, literals = [], {}

    def add(data):
        try:
            text = oracle.render(data)
        except Exception as exc:
            raise ValueError(f"tag {int.from_bytes(data[:2], 'little')} {data[:40].hex()}") from exc
        vectors.append(data.hex()+"\t"+text.encode().hex())
        return text

    for data in base:
        add(data)
    print("all", len(vectors), "top-level tags")
    for group, tag, off, n, prefix, suffix in [
            ("EVENT", 57, 2, 6, "Eth event mismatch: expected ", " but got Deposit."),
            ("CANCEL", 201, 2, 2, "", " asset=12345678"),
            ("BORROW", 241, 2, 13, "Borrow/Lend error: ", ""),
            ("OUTCOME", 403, 2, 10, "Outcome error: ", ""),
            ("ORDER", 61, 8, 27, "Error placing new order during modify: ", ""),
            ("ETH", 352, 16, 37, "L1 eth api error: ", "")]:
        items = {}
        for k in range(n):
            if tag == 352:
                # Retain only simple vtable string arms with no nested payload reads.
                table = 0x940e64
                va = table + struct.unpack_from("<i", image.blob, image.offset(table)+4*k)[0]
                require(image.fde(va)[0] == 0x5bd7df0, "ETH table")
                if oracle.rig.m.read_code(va, 7).hex() != "488b3e488b4608":
                    continue
            if tag == 61:
                if k == 2:
                    data = changed(base[tag], off, "QQQd", len(DATA), D, len(DATA), 1.25)
                else:
                    data = changed(base[tag], off, "Qdd", SIGN+k, 12.625, 0.875)
            else:
                data = changed(base[tag], off, "B", k)
            text = add(data)
            require(text.startswith(prefix) and text.endswith(suffix), group)
            if tag != 61 or k not in (1, 2, 6):
                items[k] = text[len(prefix):len(text)-len(suffix)]
        literals[group] = items
    for data in [changed(base[33], 24, "I", 0), changed(base[57], 3, "B", 5),
                 changed(base[120], 2, "B", 1), changed(base[121], 2, "B", 1),
                 changed(base[0], 2, "20s", bytes(20)), changed(base[25], 2, "20s", bytes([255])*20),
                 changed(base[61], 8, "Qdd", SIGN+6, 0.125, 0.25),
                 changed(base[200], 8, "Qd", SIGN+1, 10.0),
                 changed(base[392], 8, "QQQd", len(DATA), D, len(DATA), 5.0)]:
        add(data)
    for ordinal, flags, secs, nanos in [(1, 11, 0, 0), (365, 11, 86399, 123000000),
                                         (32, 11, 42, 123456000), (60, 11, 3599, 1000000000)]:
        add(changed(base[160], 4, "III", (2026 << 13) + (ordinal << 4) + flags, secs, nanos))
    for value in (0, 1, 99, 100, 999, 1000, 10000, 2**32-1):
        for tag, off, fmt in [(83, 4, "I"), (90, 8, "Q"), (203, 8, "Q"),
                              (406, 4, "I"), (136, 2, "B")]:
            add(changed(base[tag], off, fmt, value & 255 if fmt == "B" else value))
    return vectors, literals


def main():
    image = model.load_image(expected=TARGET)
    oracle = Oracle(image)
    print(HERE.name, TARGET)
    vectors, groups = run(oracle, image)
    text = ["// #115 nested Display literals extracted by RE-005-node115-action-error-arguments/probes.py."]
    for name, entries in groups.items():
        print(name, len(entries))
        text += ["", f"pub(super) fn {name.lower()}(selector: u8) -> Option<&'static str> {{", "    match selector {"]
        for key, value in entries.items():
            text.append(f"        {key} => Some({json.dumps(value, ensure_ascii=False, sort_keys=True)}),")
        text += ["        _ => None,", "    }", "}"]
    for path, content in [(HERE / "rendered.tsv", "record_hex\tutf8_hex\n"+"\n".join(vectors)+"\n"),
                          (ROOT / "src/action-wire/src/error_display/nested.rs", "\n".join(text)+"\n")]:
        if sys.argv[1:] == ["--write"]:
            path.write_text(content)
        require(path.read_text() == content, path.name)
    print("direct or indirect calls", *map(hex, sorted(oracle.rig.real_extra)))
    print("PASS", len(vectors), "records")


if __name__ == "__main__":
    main()
