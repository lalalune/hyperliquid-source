#!/usr/bin/env python3
"""Control for RE-001-i3925-vaults-subaccount-abi-encode: a hand-written token vector is not the target.

Builds harness/ with main.rs replaced by
    fn alt(a: (String, [u8; 20], usize, u64)) -> Vec<u8> {
        ethabi::encode(&vec![Token::String(a.0), Token::Address(a.1.into()),
                             Token::Uint(U256::from(a.2)), Token::Uint(U256::from(a.3))])
    }
The body is also 389 B with the same instructions, but the address copy and the U256 zeroing are scheduled
after the string move, so its masked body occurs nowhere in .text.
"""
import importlib.util
import shutil
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("i3925_abi_encode_verify", HERE / "verify.py")
D = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(D)

ALT = (
    "#![forbid(unsafe_code)]\n"
    "use ethers_core::abi::Token;\nuse ethers_core::types::{Address, U256};\n"
    "#[global_allocator]\nstatic GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;\n"
    "#[inline(never)]\npub fn alt(a: (String, [u8; 20], usize, u64)) -> Vec<u8> {\n"
    "    ethabi::encode(&vec![Token::String(a.0), Token::Address(Address::from(a.1)), "
    "Token::Uint(U256::from(a.2)), Token::Uint(U256::from(a.3))])\n}\n"
    "fn main() {\n    core::hint::black_box(alt as fn((String, [u8; 20], usize, u64)) -> Vec<u8>);\n}\n"
)


def main():
    data = D.V.load_target()
    with tempfile.TemporaryDirectory(prefix="i3925-abi-ctl-") as tmp:
        work = Path(tmp) / "pkt"
        shutil.copytree(HERE / "harness", work / "harness")
        (work / "harness/src/main.rs").write_text(ALT)
        D.V.HERE = work
        D.V.BIN_NAME = "hl_i3925_subacct_abi"
        D.V.SYMBOL_PART = "3alt17h"
        D.V.EXPECTED = {D.SIZE: [D.START]}
        found = D.V.rebuild()
    if not (len(found) == 1):
        raise AssertionError(found)
    sym, body, relocs = found[0]
    hits = D.V.masked_hits(data, body, relocs)
    print("control alt shape:", len(body), "B, masked occurrences in .text:", [hex(h) for h in hits])
    if not (len(body) == D.SIZE and hits == []):
        raise AssertionError()
    print("CONTROL OK: same size, no masked match; the AbiEncode tuple shape is required")


if __name__ == "__main__":
    main()
