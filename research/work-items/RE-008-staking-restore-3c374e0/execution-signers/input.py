"""Serialize existing target interpreter observations for the Rust replay."""
import json
from pathlib import Path
q = Path("research/work-items/RE-012-node115-gossip-stake-projection")
groups = json.loads((q/"records.json").read_text())["globals"]
for data, result in map(json.loads,(q/"cases.jsonl").read_text().splitlines()):
    tag,limit,minimum,active,profiles,own,members,_,_ = data
    if not tag:
        assert result is None
        continue
    print(minimum, "-" if limit is None else limit)
    for rows in (groups[hex(0x64fdb30+32*tag)][1],active,profiles,own,members,*result):
        print(len(rows))
        for row in rows:
            print(*(row if isinstance(row,list) else [row]))
