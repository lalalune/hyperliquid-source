import json, subprocess, sys
from pathlib import Path
root = 'research/work-items/RE-012-node115-vault-summaries-'
def data(part):
    return json.loads(Path(root+part+'/records.json').read_bytes())['derived']
e = data('cache-read')['emulation']
keys = [f['key'] for f in data('response')['record_fields']]
rows = []
for i, rec in enumerate(e['select_records']):
    leader, time = rec.split()
    rows.append(dict(zip(keys, [f'v{i}', '0x'+('%02x'%(160+i))*20, '0x'+leader,
        str(i*1.25-2), bool(i%2), {'type':'normal'}, int(time)], strict=True)))
cases = []
for vector in e['select_vectors']:
    query, chosen = vector.split(' :')
    mode, addr, cutoff = query.split()
    if mode != 'some' and int(cutoff) == 2**64-1:
        continue  # unreachable after subtraction
    now = min(2**64-1, int(cutoff)+7200000)
    fields = [{'leader':'0x'+addr}, {'leader':'0X'+addr.upper()}] if mode=='some' else [
        {}, {'leader':None}, {'nested':{'leader':'0x'+addr}}]
    for field in fields:
        for req in [dict(type='vaultSummaries',**field),dict(**field,type='vaultSummaries')]:
            cases.append((now, req, [rows[int(i)] for i in chosen.split()]))
for clock in e['cutoff_vectors']:
    now, cutoff = map(int,clock.split())
    cases.append((now,dict(type='vaultSummaries'),[r for r in rows if r[keys[-1]]>=cutoff]))
for bad in [False, {}, 1, '0x00','0x'+'gg'*20]:
    cases.append((0,dict(type='vaultSummaries',leader=bad),None))
lines = e['select_records']+[f'{n} {json.dumps(req)}' for n,req,_ in cases]
out = subprocess.check_output([sys.argv[1]],input='\n'.join(lines)+'\n',text=True)
for line,(now,req,want) in zip(out.splitlines(),cases,strict=True):
    if want is None:
        assert line.startswith('422 '),line
    else:
        assert line == '200 '+json.dumps(want,separators=(',',':')), (line,req,now,want)
print(json.dumps(dict(http_pass=len(cases),total=len(cases),local_errors=5)))
