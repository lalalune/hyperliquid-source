"""Build inputs for comparing the two immediate serde paths in the archive reader."""
from hashlib import sha256
from pathlib import Path
import shutil
import sys

previous = Path("research/work-items/RE-009-i3910-decode-reference")
output = Path(sys.argv[1])
output.mkdir()
for name in ("Cargo.lock", "driver.rs", "tags.rs"):
    shutil.copyfile(previous / name, output / name)

manifest = (previous / "Cargo.toml").read_text(encoding="utf-8").replace("codegen-units = 2", "codegen-units = 5")
probe = (previous / "probe.rs").read_text(encoding="utf-8").split("// Keep the item release boundary")[0]
probe = "#![forbid(unsafe_code)]\n" + probe.replace("Vec<Item<ReceiptWire>>", "Vec<ReceiptWire>")
probe = probe.replace(", ReceiptWire, SealedBlockWire", ", ReceiptWire")
probe = probe.replace("    decode::<Archive>(data);", """    decode::<Archive>(data);
    decode::<Vec<(u64, Archive)>>(data);""")
probe = probe.replace("type Inner = UniqueMap<Input, Output>;", """type Inner = UniqueMap<Input, Output>;
        admission::retain_elements();""")
probe += """#[derive(Deserialize)]
pub struct SystemTxWire {
    pub tx: node115_archive_block::transaction::TransactionWire,
    pub receipt: Option<ReceiptWire>,
    #[serde(default)]
    pub from: Option<Address>,
}

use admission::SealedBlockWire;
"""
admission = (previous / "admission.rs").read_text(encoding="utf-8")
admission = admission.replace("node115_archive_block::EvmBlockWire", "EvmBlockWire")
admission = admission.replace("{checked::SignedTransaction, wire::SealedBlockWire}", "checked::SignedTransaction")
admission += "\n" + Path(__file__).with_name("layout.rs").read_text(encoding="utf-8")
for name, source in [("Cargo.toml", manifest), ("admission.rs", admission), ("probe.rs", probe)]:
    (output / name).write_text(source, encoding="utf-8")
for path in sorted(output.iterdir()):
    print(sha256(path.read_bytes()).hexdigest(), path.name)
