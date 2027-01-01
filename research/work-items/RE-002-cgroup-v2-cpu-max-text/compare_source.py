"""Compare the #115 text projection with the pinned public num_cpus Linux reader."""
import base64
import gzip
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile

packet = Path(__file__).resolve().parent
root = packet.parents[2]
archive = packet.parent / "RE-002-cpu-quota-115/upstream-source.json.gz"
raw = next(entry for entry in json.loads(gzip.decompress(archive.read_bytes()))["streams"]
           if entry["label"] == "src/linux.rs")
source = base64.b64decode(raw["base64"])
assert hashlib.sha256(source).hexdigest() == "378ea174d00d560e16fda4b09fb523dda5f4c6f420e46af7d317393a39d88dd1"
source = source.decode()

# Compile the original Cgroup methods from the authenticated archive. The
# temporary driver chooses V2 and supplies its own directory as the mount.
def item(prefix):
    start = source.index(prefix)
    opening = source.index("{", start)
    depth = 1
    end = opening + 1
    while depth:
        depth += (source[end] == "{") - (source[end] == "}")
        end += 1
    return source[start:end]

driver = """
use std::fs::File;
use std::io::Read;
use std::path::PathBuf;
macro_rules! debug { ($($tokens:tt)*) => {} }
"""
driver += item("macro_rules! some") + "\n" + item("enum CgroupVersion") + "\n" + item("struct Cgroup {")
driver += "\nimpl Cgroup {\n" + "\n".join(item("fn "+name+"(") for name in
    ("cpu_quota", "quota_us", "period_us", "max", "param", "raw_param")) + "\n}\n"
driver += r'''
fn main() {
    let tmp = std::env::args().nth(1).unwrap();
    let base = PathBuf::from(tmp);
    let fixture = base.join("cpu.max");
    let cg = Cgroup { version: CgroupVersion::V2, base };
    let values = ["0", "1", "03", "+251", "-1", "max", "18446744073709551615",
                  "18446744073709551616", "１", "", "+"];
    let mut count = 0;
    for q in values {
        for p in values {
            for sep in [" ", "  ", "\t"] {
                for ending in ["", "\n", "\r\n", "\r", " extra\n1 1", "\n999 2"] {
                    let text = format!("{q}{sep}{p}{ending}");
                    std::fs::write(&fixture, &text).unwrap();
                    let actual = node115_base::cgroup_v2::quota_from_cpu_max(&text).map(|s| s.rounded_quota);
                    assert_eq!(actual, cg.cpu_quota().map(|v| v as u64), "{text:?}");
                    count += 1;
                }
            }
        }
    }
    println!("{count} native-source reference file comparisons passed");
}
'''
with tempfile.TemporaryDirectory() as temp:
    work = Path(temp)
    (work/"src").mkdir()
    (work/"src/main.rs").write_text(driver)
    path = json.dumps(str(root/"src/node115-base"), sort_keys=True)
    (work/"Cargo.toml").write_text('[package]\nname="quota-reference"\nversion="0.0.0"\nedition="2024"\n'
                                   '[dependencies]\nnode115-base={path='+path+'}\n')
    subprocess.run(["cargo", "+1.95.0", "run", "--offline", "--quiet", "--", temp], cwd=work, check=True)
