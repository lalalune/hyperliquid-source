"""Give the existing forwarder concrete archive types in private build sources."""
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent


def edit(src, old, new):
    if src.count(old) != 1:
        raise ValueError(old)
    return src.replace(old, new)


def span(src, start, end, text):
    if src.count(start) != 1 or src.count(end) != 1:
        raise ValueError((start, end))
    return src[:src.index(start)] + text + src[src.index(end):]


def project(folder, mode):
    if mode not in ("typed", "iterator", "batch", "both"):
        raise ValueError(mode)
    p = folder/"projection.rs"
    r = p.read_text(encoding="utf-8")
    r = edit(r, "use std::cell::Cell;\n", "")
    r = edit(r, "use std::sync::atomic::{AtomicU64, Ordering};\n", "")
    r = span(r, "#[derive(Clone)]\n#[repr(C)]\npub struct TransactionRecord",
             "impl From<NodeBlock>", (HERE/"typed.rs").read_text(encoding="utf-8")+"\n")
    r = span(r, "    assert!(offset_of!(Block, block.0.height)", "    assert!(offset_of!(Block, receipts)",
             """    assert!(offset_of!(Block, block.0.header.number) == 544);
    assert!(offset_of!(Block, block.0.hash) == 768);
    assert!(offset_of!(Block, block.0.body.transactions) == 816);
    assert!(size_of::<crate::evm::Receipt>() == 40);
    assert!(size_of::<crate::evm::SystemTx>() == 288);
""")
    r = span(r, "#[inline(never)]\n#[cold]\nfn cache", "#[inline(always)]\nfn observe", "")
    r = span(r, "    if e.block.0.state.load", "    hashrow::put_height",
             "    let hash = e.block.0.hash.get_or_init(|| e.block.0.header.hash_slow()).0;\n")
    r = edit(r, "e.block.0.txs.iter()", "e.block.0.body.transactions.iter()")
    r = edit(r, "*resolve(t),", "t.tx_hash().0,")
    p.write_text(r, encoding="utf-8")
    root = folder/"probe.rs"
    text = edit(root.read_text(encoding="utf-8"), "self.block.0.height", "self.block.0.header.number")
    if mode in ("iterator", "both"):
        text += "\n" + (HERE/"retain.rs").read_text(encoding="utf-8")
    if mode in ("batch", "both"):
        evm = folder/"evm.rs"
        evm.write_text(edit(evm.read_text(encoding="utf-8"), "pub receipts: Vec<Receipt>,",
                            "pub receipts: crate::Batch<Receipt>,"), encoding="utf-8")
        text += "\n" + (HERE/"batch.rs").read_text(encoding="utf-8")
    root.write_text(text, encoding="utf-8")


def prepare(folder):
    # Keep all the parent builds and flags, including their typed hash row
    # construction. Only the forwarder's input and three dependencies change.
    old = Path("research/work-items/RE-009-i3910-writer-reference")
    folder.mkdir()
    (folder/"writers.py").write_bytes((old/"writers.py").read_bytes())
    code = (old/"forward.py").read_text(encoding="utf-8")
    code = edit(code, 'mkdir objects', '''python3 -B "$PROJECTION" src "$CASE"
flags+=(-L "dependency=$TX")
for pkg in alloy_consensus alloy_primitives once_cell; do
    archive=("$TX"/lib"$pkg"-*.rlib)
    test "${#archive[@]}" = 1
    test -f "${archive[0]}"
    name=$pkg
    if [ "$pkg" = alloy_primitives ]; then name=signed_primitives; fi
    flags+=(--extern "$name=${archive[0]}")
done
mkdir objects''')
    (folder/"forward.py").write_text(code, encoding="utf-8")


if __name__ == "__main__":
    if sys.argv[1] == "--prepare":
        prepare(Path(sys.argv[2]))
    else:
        project(Path(sys.argv[1]), sys.argv[2])
