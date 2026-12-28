"""Compare two receiver hypotheses using the existing independent Rust source."""
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PACKET = HERE.parent / "RE-001-i3925-vaults-holding-value"
sys.path.insert(0, str(PACKET))
import packet


def outer(src):
    # Retain the separate base lookup boundary. Change its result type as well
    # as the parameter type, so the new source needs no casts or type punning.
    base = src / "base/src/lib.rs"
    path = src / "l1/src/vault_amount.rs"
    text = base.read_text(encoding="utf-8")
    bare = 'Map<u64, [u64; 4]>'
    if text.count(bare) != 2 or path.read_text(encoding="utf-8").count("held: &" + bare) != 2:
        raise ValueError("unexpected base or conversion signature")
    text = text.replace('pub users: ' + bare, 'pub users: UserState')
    text = text.replace('-> &' + bare, '-> &UserState')
    base.write_text(text + """
#[repr(C)]
pub struct UserState {
    pub positions: Map<u64, [u64; 4]>,
    pub tail: [u64; 3],
}
const _: () = assert!(std::mem::size_of::<UserState>() == 56);
""", encoding="utf-8")
    text = path.read_text(encoding="utf-8").replace('held: &' + bare, 'held: &UserState')
    text = text.replace('held.get(', 'held.positions.get(')
    text = text.replace('let extra = held\n', 'let extra = held.positions\n')
    path.write_text(text.replace('use hl_i3925_b3_base::{', 'use hl_i3925_b3_base::{UserState, '), encoding="utf-8")


def compile_one(src, name, target):
    dst = src.parent / (name+"-build")
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "-j2", "--offline", "--locked", "--quiet",
                    "--target", "x86_64-unknown-linux-gnu", "--target-dir", dst,
                    "--manifest-path", src/"Cargo.toml"], check=True,
                   env=dict(os.environ, CARGO_INCREMENTAL='0', RUSTFLAGS='-Csave-temps'))
    objects = packet.Build(str(dst/"x86_64-unknown-linux-gnu/release/deps"))
    results = {}
    for sym, va in [('13holding_value', 0x3694920), ('8Accounts12vault_amount', 0x44a9430)]:
        fn, = [f for obj in objects.objs for f in obj.funcs if sym in f[0]]
        _, raw, relocations, *_ = fn
        if not packet.same_function(target, fn, va):
            raise ValueError(f"{name} {va:#x} FDE or non-relocation bytes differ")
        fields = []
        covered = set()
        for offset, typ, symbol, addend in relocations:
            if typ not in (*packet.PC, *packet.GOT) or offset < 0 or offset+4 > len(raw):
                raise ValueError("unexpected relocation")
            covered.update(range(offset, offset+4))
            fields.append((offset, typ, addend, packet.strip(symbol.name)))
        if len(covered) != 4*len(fields):
            raise ValueError("overlapping fields")
        expected = target.read(va, len(raw))
        print(name, hex(va), len(raw), hashlib.sha256(raw).hexdigest(),
              "raw equal", sum(a == b for a, b in zip(raw, expected)),
              "outside fields", len(raw)-len(covered))
        if name == "prefix":
            for field in fields:
                print("  ", *field)
            for i in range(len(raw)):
                if i in covered:
                    continue
                changed = bytearray(raw)
                changed[i] ^= 1
                if packet.same_function(target, (fn[0], changed, *fn[2:]), va):
                    raise ValueError(f"accepted mutation at {va+i:#x}")
            print("one-bit changes rejected", len(raw)-len(covered))
        results[va] = raw, fields
    return results


if __name__ == "__main__":
    target = packet.Target()
    print(packet.SHA)
    (ROOT/"work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT/"work") as tmp:
        results = []
        for variant in ["prefix", "outer"]:
            src = Path(tmp) / variant
            shutil.copytree(PACKET/"harness", src, ignore=shutil.ignore_patterns("target"))
            if variant == "outer":
                outer(src)
            results.append(compile_one(src, variant, target))
        if results[0] != results[1]:
            raise ValueError("raw objects or relocation descriptors differ")
        print("Both bodies and their relocation descriptors agree between hypotheses.")
