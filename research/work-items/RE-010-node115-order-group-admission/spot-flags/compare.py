import hashlib, json, subprocess, sys
from pathlib import Path
sha=lambda b:hashlib.sha256(b).hexdigest()
source=Path(sys.argv[1])
target=Path('artifacts/node/115/hl-node').read_bytes()
out=Path(sys.argv[2])
result=[]
for va,size,name in [(0x3c11a70,278,'4flag'),(0x4556d70,289,'6locate')]:
    obj=Path('work/flags.o')
    sym,=[line.split()[-1] for line in subprocess.check_output(['nm','-S',obj],text=True).splitlines() if name in line]
    subprocess.run(['objcopy','-O','binary','-j','.text.'+sym,obj,'work/body.flags'],check=True)
    built=Path('work/body.flags').read_bytes()
    ref=target[va-4096:va-4096+size]
    diffs=[i for i,(a,b) in enumerate(zip(ref,built)) if a!=b]
    result.append(dict(label=sym,va=hex(va),target_digest=sha(target),source=str(source),source_digest=sha(source.read_bytes()),
                       size=size,compiled_size=len(built),target_body=sha(ref),compiled_body=sha(built),
                       raw_equal=ref==built,raw_difference_offsets=diffs,extent_delta=len(built)-size))
    (out/(name+'.hex')).write_text(built.hex()+'\n', encoding="utf-8")
    print(hex(va),size,len(built),len(diffs),'unequal shared offsets')
(out/'comparison.json').write_text(json.dumps(result,indent=2)+'\n', encoding="utf-8")
