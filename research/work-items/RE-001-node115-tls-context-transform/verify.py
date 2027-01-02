#!/usr/bin/env python3
import hashlib,json
from pathlib import Path
ROOT=Path(__file__).resolve().parents[3]
TARGET=ROOT/"artifacts/node/115/hl-node"
SHA="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
DATA=json.loads((Path(__file__).parent/"records.json").read_text())
def main():
 data=TARGET.read_bytes()
 if not (hashlib.sha256(data).hexdigest()==SHA==DATA["sha256"]):
     raise AssertionError()
 if not (len(DATA["windows"])==5):
     raise AssertionError()
 for row in DATA["windows"]:
  raw=bytes.fromhex(row["bytes"]); va=int(row["va"],16)
  if not (data[va-0x1000:va-0x1000+len(raw)]==raw):
      raise AssertionError()
 excerpt=(Path(__file__).parent/"excerpts.objdump.txt").read_text()
 for marker in ("5cf9627","5cf9664","5cf96db","5ce01f0","5ce023f"):
  if not (marker in excerpt):
      raise AssertionError()
 print(json.dumps({"target_sha256":SHA,"windows_verified":5,"captured_code_executed_or_emulated":False},sort_keys=True))
if __name__=="__main__": main()
