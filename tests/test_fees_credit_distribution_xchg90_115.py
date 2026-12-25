import importlib.util, pathlib, sys
ROOT = pathlib.Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("fees_credit_distribution_115", ROOT / "tools" / "fees_credit_distribution_115.py")
mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)

def run(code, rax, r8):
    ins = mod.decode_one(code, 0, 0x1000)
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0]*16; m.regs[0] = rax; m.regs[8] = r8
    # execute via the module evaluator entry if present, else decoder-only check
    return ins, m

def test_66_41_90_is_xchg_ax_r8w():
    ins, _ = run(bytes([0x66, 0x41, 0x90]), 0, 0)
    assert ins.op == "xchg", ins.op
    assert ins.ops == (("r", 0, 16), ("r", 8, 16)), ins.ops
    assert ins.size == 3

def test_41_90_is_xchg_eax_r8d_and_49_90_rax_r8():
    ins, _ = run(bytes([0x41, 0x90]), 0, 0)
    assert ins.op == "xchg" and ins.ops == (("r", 0, 32), ("r", 8, 32)), (ins.op, ins.ops)
    ins, _ = run(bytes([0x49, 0x90]), 0, 0)
    assert ins.op == "xchg" and ins.ops == (("r", 0, 64), ("r", 8, 64)), (ins.op, ins.ops)

def test_plain_90_and_66_90_stay_nop():
    for code in (bytes([0x90]), bytes([0x66, 0x90])):
        ins, _ = run(code, 0, 0)
        assert ins.op == "nop", (code.hex(), ins.op)

if __name__ == "__main__":
    test_66_41_90_is_xchg_ax_r8w(); test_41_90_is_xchg_eax_r8d_and_49_90_rax_r8(); test_plain_90_and_66_90_stay_nop()
    print("PASS")
