"""Emit native ordering or split-limit controls. Keep the primary fixture generator unchanged."""
from pathlib import Path
import sys

s = Path(__file__).with_name("reference.cc").read_text()
source,main = s.split("int main() {")
if sys.argv[1:] == ["limits"]:
    if source.count("ro.snapshot=&snap;") != 1:
        raise ValueError("snapshot input")
    print(source.replace("ro.snapshot=&snap;","ro.snapshot=nullptr;"))
    print("""int main() {
  run("split5",5,42,kDisableGlobalSequenceNumber,kDisableGlobalSequenceNumber,true);
  return !files || !rows || !queries;
}""")
    sys.exit(0)
if sys.argv[1:] != ["ties"]:
    raise ValueError("expected ties or limits")
needle = "  auto pt=points(external),rg=dels?ranges(external):vector<Row>{};"
if source.count(needle) != 1:
    raise ValueError("native inputs")
print(source.replace(needle,needle+"""
  // Exact sequence ties distinguish the descending type component of a trailer.
  pt = {{"a",5,kTypeValue,"A"},
        {"b",19,kTypeValue,"higher"},{"b",19,kTypeDeletion,""},
        {"b",8,kTypeSingleDeletion,""},{"b",8,kTypeValue,"lower"},
        {"b",1,kTypeValue,"visible"},
        {"c",9,kTypeSingleDeletion,""},{"c",9,kTypeValue,"also lower"},
        {"c",9,kTypeDeletion,""},{"c",1,kTypeValue,"previous"}};
"""))
print("""int main() {
  run("ties",5,20,kDisableGlobalSequenceNumber,kDisableGlobalSequenceNumber,false);
  run("ties0",0,55,kDisableGlobalSequenceNumber,kDisableGlobalSequenceNumber,false);
  return !files || !rows || !queries;
}""")
