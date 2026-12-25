import pickle,json,re,collections,csv
R=str(__import__('pathlib').Path(__file__).resolve().parents[4])+'/research/'
d=pickle.load(open('scan.pickle','rb'))
END,LOC,callers,loads,slots,reg=[d[k] for k in ('END','LOC','callers','loads','slots','reg')]
FP=re.compile(r'(?:^|/)((?:base|db|evm_rpc|global_constants|info_server|l1|net_utils|node|[a-z_]+)/src/.*\.rs)$')
def fp(p): return not (p.startswith(('/','library/')) or '/rustc/' in p or 'registry/src' in p)
inv={r['start']:r for r in json.load(open(R+'work-items/RE-007-node115-dex-registry-function-inventory/inventory.json'))['rows']}
def locs(a): return sorted({LOC[l] for _,l in loads.get(a,())})
def fplocs(a): return [x for x in locs(a) if fp(x[0])]
openset=[a for a in END if a not in reg and any('l1/src/dex_registry' in x[0] for x in fplocs(a))]
given=[a for a in openset if a in inv and inv[a]['decision'].startswith('callers:')]
only=[a for a in given if all('l1/src/dex_registry' in x[0] for x in fplocs(a))]
G=[a for a in inv if inv[a]['decision'].startswith('callers:') and any('l1/src/dex_registry' in x[0] for x in fplocs(a))]
LATER={0x5a18b30,0x5a197e0,0x297bfa0,0x2c2f020,0x556e360,0x556eb10,0x23fdb60}   # registered after 9a665f0e96
G115=sorted(a for a in G if a not in reg or a in LATER)
G54=[a for a in G115 if all('l1/src/dex_registry' in x[0] for x in fplocs(a))]
