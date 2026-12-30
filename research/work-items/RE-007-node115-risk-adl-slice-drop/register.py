#!/usr/bin/env python3
"""Register one dependency window after checking all shards for overlaps."""
import json
from verify import HERE, ROOT, ID, inv, overlaps, sha

def main():
    windows=inv.registry(); overlaps(windows,ID in windows)
    record=json.loads((HERE/'records.json').read_text(encoding="utf-8"))['records'][0]
    rel=str(HERE.relative_to(ROOT))
    window={'id':ID,'target':'node115','component':'risk','dependency':'rust-core',
            'start':record['start'],'end':record['end'],
            'label':'Slice drop loop over 648-byte entries, reached from auto-deleveraging',
            'source_kind':'independently authored Rust calling core::ptr::drop_in_place; unplaced compiler object',
            'target_body_sha256':record['target_body_sha256'],
            'boundary_basis':'Complete .eh_frame FDE and complete rustc 1.95.0 STT_FUNC; exact external call binding',
            'evidence':rel+'/records.json',
            'source':{'path':rel+'/bodies.bin','encoding':'binary','offset':0,'length':60,'body_sha256':record['source_body_sha256']},
            'relocations':{'path':rel+'/records.json','pointer':['records',0,'relocations']}}
    shard='research/byte-windows/risk-adl-slice-drop.json'
    (ROOT/shard).write_text(json.dumps({'schema_version':1,'windows':[window]},indent=2)+'\n', encoding="utf-8")
    p=ROOT/'research/byte-windows.json'; doc=json.loads(p.read_text(encoding="utf-8"))
    if shard not in doc['shards']: doc['shards'].append(shard)
    for name in ['records.json','bodies.bin']:
        doc['evidence_sha256'][rel+'/'+name]=sha((HERE/name).read_bytes())
    p.write_text(json.dumps(doc,indent=2)+'\n', encoding="utf-8")
    overlaps(inv.registry(),True)
if __name__=='__main__': main()
