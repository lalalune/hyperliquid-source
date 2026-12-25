"""Print the node #115 instructions that read the revm CfgEnv byte fields at context +0x260..+0x268.

Each range is a guard in revm-handler 41.0.0 transaction validation (or the CREATE handler) whose
check names the field: python3 -B cfgflags.py (needs capstone).
"""
import sys
from pathlib import Path

import capstone

sys.path.insert(0, str(Path(__file__).resolve().parent))
import census  # noqa: E402

SITES = [
    (0x5464A0F, 0x5464A32, "+0x262 skips 'tx gas limit > block gas limit' (error 2): disable_block_gas_limit"),
    (0x5464E1B, 0x5464E35, "+0x261 (disable_nonce_check) and +0x263; +0x263 == 0 goes to the caller-code test below"),
    (0x546521A, 0x5465242, "caller account code present and not delegated -> reject (EIP-3607): +0x263 is disable_eip3607"),
    (0x5464810, 0x5464817, "+0x264 loaded into al ..."),
    (0x54648A6, 0x54648CD, "... and OR-ed with 'gas price >= basefee' before error 1: +0x264 is disable_base_fee"),
    (0x4F0775E, 0x4F07765, "CREATE: +0x265 compared with 1 (enable_amsterdam_eip8037 in this layout)"),
    (0x4F07948, 0x4F0794F, "CREATE: +0x268 compared with 0xe (spec)"),
]


def main():
    image = census.Image()
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for start, end, note in SITES:
        print("== %x..%x  %s" % (start, end, note))
        for insn in md.disasm(image.read(start, end), start):
            print("  %x  %s %s" % (insn.address, insn.mnemonic, insn.op_str))


if __name__ == "__main__":
    main()
