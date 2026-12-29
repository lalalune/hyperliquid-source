"""Check #115 Client reply framing using the static x86 interpreter."""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
PACKETS = Path("research/work-items")
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def load(name, filename):
    spec = spec_from_file_location(name, PACKETS / filename)
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def check(condition, message):
    if not condition:
        raise ValueError(message)


def record(name, text):
    path = HERE / name
    if "--write" in sys.argv:
        path.write_text(text, encoding="utf-8")
    else:
        check(path.read_text(encoding="utf-8") == text, f"drift in {name}")


def bindings(vm):
    relative = vm.image.relative()
    check(relative[0x64E70A8] == 0x475B3F0 and relative[0x64E7540] == 0x4784D00,
          "bind and accepted stream slots")
    bounds = ["start\tend\tsha256\n"]
    native = ["start\tend\thex\n"]
    for entry, spans in {
        0x5A5E290: [
            (0x5A5E3EB, 0x5A5E409), (0x5A5E417, 0x5A5E433),
            (0x5A5E4B3, 0x5A5E500), (0x5A5EE4C, 0x5A5EF6F),
            (0x5A5F176, 0x5A5F1B0), (0x5A5EFA2, 0x5A5EFD8),
            (0x5A5F1CF, 0x5A5F2AE), (0x5A5F410, 0x5A5F437),
            (0x5A60032, 0x5A60085), (0x5A5F652, 0x5A5F68F),
            (0x5A602C7, 0x5A60332),
        ],
        0x4784D00: [(0x4784D00, 0x4784DAF)],
        0x5A60A50: [(0x5A60F4D, 0x5A60F58), (0x5A61503, 0x5A6153F)],
        0x5AAC6A0: [(0x5AAC6A0, 0x5AAC7B7)],
        0x5AAC7C0: [(0x5AAC96C, 0x5AAC98C)],
        0x5AAA810: [(0x5AAA9A5, 0x5AAA9DE)],
        0x5AB6CE0: [(0x5AB6D0E, 0x5AB6D35)],
        0x5AB5BE0: [(0x5AB5FD3, 0x5AB5FFC)],
    }.items():
        start, end = vm.image.exact_fde(entry)
        digest = sha256(vm.read_code(start, end - start)).hexdigest()
        bounds.append(f"{start:#x}\t{end:#x}\t{digest}\n")
        for lo, hi in spans:
            check(start <= lo < hi <= end, "span outside FDE")
            data = vm.read_code(lo, hi - lo)
            native.append(f"{lo:#x}\t{hi:#x}\t{data.hex()}\n")
    record("fdes.tsv", "".join(bounds))
    record("native.tsv", "".join(native))


def main():
    clients = load("clients", "RE-012-i11360-client-reply-results/replay.py")
    frames = load("frames", "RE-012-i3911-frame-writer-replay/verify.py")
    check(clients.DIGEST == TARGET, "unexpected target")
    vm = clients.load()  # also authenticates the full ELF and selected slots
    print("node115", TARGET)
    bindings(vm)
    # Reserve disjoint input, wrapper, output and allocation areas in the
    # simulated heap. The original probe supplied a 512-byte output.
    ref, dest = clients.HEAP_BASE + 0x600, clients.HEAP_BASE + 0x800
    rows = ["count\tport\tcharge\tframe_hex\n"]
    for count in (2, 13, 14):
        body = bytes([0, 0, count]) + b"".join(
            clients.client(17 + i, False) for i in range(count)
        )
        mem = vm.memory
        mem.reset(0x20000)
        cursor = clients.HEAP_BASE + 0x1000

        def alloc(machine):
            nonlocal cursor
            size = machine.regs[clients.RDI]
            check(0 < size < 0x10000, "unexpected allocation")
            machine.regs[clients.RAX] = cursor
            cursor += (size + 15) & ~15
            check(cursor < clients.HEAP_BASE + 0x20000, "out of simulated memory")

        def copy(machine):
            mem.copy(machine.regs[clients.RDI], machine.regs[clients.RSI], machine.regs[clients.RDX])
            machine.regs[clients.RAX] = machine.regs[clients.RDI]

        vm.slots = {0x6355830: alloc, clients.MEMCPY: copy}
        mem.put_bytes(clients.SRC, body)
        mem.put_bytes(clients.CTX, struct.pack("<5Q", 1, 1_000_000, clients.SRC, len(body), 0))
        check(vm.run(clients.READ, {clients.RDI: clients.OUT, clients.RSI: clients.CTX}) == clients.OUT,
              "reader return")
        check(clients.classify(mem) == (f"clients:{count}", True), "typed result")
        end, left, charged = struct.unpack("<3Q", mem.bytes_at(clients.CTX + 16, 24))
        check(end == clients.SRC + len(body) and left == 0, "cursor")
        mem.write(ref, 8, clients.OUT)
        mem.put_bytes(clients.CTX, struct.pack("<5Q", 1, 4096, 2048, dest, 0))
        ret = vm.run(clients.WRITE, {clients.RDI: ref + 16, clients.RSI: ref,
                                     clients.RDX: clients.CTX})
        check(ret == ref + 16 and mem.read(ret, 8) == 8, "writer return")
        length = mem.read(clients.CTX + 32, 8)
        check(length == len(body) and mem.bytes_at(dest, length) == body, "writer bytes")
        for port in (4002, 3999):
            run = frames.Run(vm.image, {"payload": body, "port": port, "seconds": None})
            result = run.poll([("w", 4096)], False)
            check(result["result"] == ("ok",), "frame write")
            raw = bytes(run.written)
            check(int.from_bytes(raw[:4], "big") == len(raw) - 5, "header")
            check(raw[4] == (len(body) >= 1025 and port == 4002), "marker")
            rows.append(f"{count}\t{port}\t{charged}\t{raw.hex()}\n")
            print(count, port, "body", length, "charged", charged, "frame", len(raw),
                  "compressed", raw[4], sha256(raw).hexdigest())
            if count == 14:
                # Affect only the interpreter's private instruction view.
                change = (0x5AB6D10, "01040000", "02040000") if port == 4002 else (
                    0x5AB6D21, "60f0ffff", "61f0ffff"
                )
                va, old, new = change
                check(vm.read_code(va, 4).hex() == old, "mutation operand")
                patches = {va + i: b for i, b in enumerate(bytes.fromhex(new))}
                altered = frames.Run(vm.image, run.case, patches)
                check(altered.poll([("w", 4096)], False)["result"] == ("ok",), "control write")
                check(altered.written[4] != raw[4], "mutation did not change the frame")
                print(f"rejected change at {change[0]:#x} marker={altered.written[4]}")
    record("frames.tsv", "".join(rows))


if __name__ == "__main__":
    main()
