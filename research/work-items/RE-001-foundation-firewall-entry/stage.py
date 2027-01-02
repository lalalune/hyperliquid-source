"""Test FirewallEntry field order under the IPv4 map root."""
from pathlib import Path
import subprocess
import sys

h = Path(sys.argv[1])
subprocess.run([sys.executable, "-B", "research/work-items/RE-001-foundation-epoch-default/stage.py", h], check=True)
lib = h / "l/src/lib.rs"
text = lib.read_text()
mark = "#[inline(never)]\npub fn exercise_all(b: &[u8]) {"
if not (text.count(mark) == 1):
    raise AssertionError()
fields = ["allowed: bool", "name: String"]
if "--reverse" in sys.argv:
    fields.reverse()
model = "\n#[derive(De)]\nstruct FirewallEntry { " + ", ".join(fields) + " }\n"
lib.write_text(text.replace(mark, model + mark + """
    use_it::<L1Map<std::net::Ipv4Addr, FirewallEntry>>(b);"""))
