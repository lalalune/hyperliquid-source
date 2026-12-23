"""Static output-store census and differential for the withdrawal signer."""
from pathlib import Path
import runpy
import subprocess
import capstone as cs

entry = runpy.run_path(str(Path(__file__).parents[1] / "withdrawal-entry/replay.py"))
start, end = 0x36ca5b0, 0x36ca93b
decoder = entry["decoder"]
raw = entry["image"][start-4096:end-4096]
code = {i.address: i for i in decoder.disasm(raw, start)}
assert sum(i.size for i in code.values()) == end - start
print("full linear decode", len(code), "instructions", len(raw), "bytes")
stores, calls = [], []
for pc, i in code.items():
    if i.mnemonic == "call":
        calls.append(i.operands[0].imm)
    elif not ("rbx" in i.op_str or pc in (0x36ca90c, 0x36ca911, 0x36ca90a, 0x36ca923, 0x36ca6ee)):
        continue
    print(hex(pc), i.bytes.hex(), i.mnemonic, i.op_str)
    dst = i.operands[0]
    if dst.type == cs.CS_OP_MEM and i.reg_name(dst.mem.base) == "rbx":
        # Capstone 5.0.7 mislabels the 0f 11 memory destination.
        assert i.mnemonic == "mov" or (i.mnemonic == "movups" and i.bytes[:2] == b"\x0f\x11")
        stores.append(pc)
assert calls == [0x4551810, 0x37c5530]
assert code[0x36ca5c3].op_str == "rbx, rdi"
missing = [0x36ca6e1, 0x36ca6e6]
hit = [0x36ca916, 0x36ca91a, 0x36ca91e]
miss = [0x36ca925]
assert stores == missing + hit + miss
assert code[0x36ca90a].operands[0].imm == miss[0]
for pc in [0x36ca923, 0x36ca6ee]:
    assert code[pc].operands[0].imm == 0x36ca92a


def project(ins):
    stack = bytes(range(32))
    regs = {}
    for pc in (0x36ca90c, 0x36ca911):
        dst, src = ins[pc].operands
        off = src.mem.disp - 0x50
        regs[dst.reg] = stack[off:off+src.size]
    for path in (missing, miss, hit):
        for seed in (128, 255):
            buf = bytearray(seed ^ i for i in range(112))
            for pc in path:
                dst, src = ins[pc].operands
                value = regs[src.reg] if src.type == cs.CS_OP_REG else src.imm.to_bytes(dst.size, "little")
                assert len(value) == dst.size
                buf[dst.mem.disp:dst.mem.disp+dst.size] = value
            yield buf


images = list(project(code))
for pc in stores:
    data = code[pc].bytes.copy()
    data[-1] ^= 1
    changed = next(decoder.disasm(bytes(data), pc))
    assert list(project({**code, pc: changed})) != images
    print("detected", hex(pc), data.hex())
print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
for flags in ([], ["--release"]):
    args = ["cargo", "+1.95.0", "test", "--offline", "--locked", "--manifest-path",
            "src/bridge/Cargo.toml", *flags, "--test", "withdrawal_signer_stores",
            "--", "--nocapture"]
    print(*args)
    out = subprocess.check_output(args, text=True)
    actual = [bytes.fromhex(s[8:-1].replace(",", "")) for s in out.splitlines()
              if s.startswith("helper [")]
    assert actual == images
    for buf in actual:
        print(buf.hex())
    print("PASS images=6/6 bytes=672/672 mutated_stores=6/6")
