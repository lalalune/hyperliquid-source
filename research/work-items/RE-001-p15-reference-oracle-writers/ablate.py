import os,re,shutil,subprocess,sys


def _rmtree_strict(path):
    """rmtree that tolerates a missing path but surfaces real deletion errors."""
    try:
        shutil.rmtree(path)
    except FileNotFoundError:
        pass

H=chr(35)
P='research/work-items/RE-001-p15-reference-oracle-writers'
T=os.environ['TMPDIR']+'/abl'
rep=open(P+'/probe/replies.rs').read(); ring=open(P+'/probe/ring.rs').read()
V={
 'committed probe':(rep,ring),
 'without the Option take in RingMap::serialize':(rep,ring.replace('let mut it = Some(self.iter());\n        serializer.collect_seq(it.take().unwrap())','serializer.collect_seq(self.iter())')),
 'without inline on RingMap::iter':(rep,ring.replace('    '+H+'[inline]\n    pub fn iter','    pub fn iter')),
 'without inline(never) on ReferenceOracleConfigs::serialize':(rep.replace('    '+H+'[inline(never)]\n    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {\n        let mut v = s.serialize_struct("ReferenceOracleConfigs"','    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {\n        let mut v = s.serialize_struct("ReferenceOracleConfigs"'),ring),
 'without the ror module (Ror in the module of Oracle)':(rep.replace('mod ror {\nuse super::*;\n','',1).replace('}\nuse ror::Ror;\n','',1),ring),
}
for i,(name,(r,g)) in enumerate(V.items()):
    d=T+'/v%d'%i; _rmtree_strict(d); os.makedirs(d+'/probe')
    assert i==0 or (r,g)!=(rep,ring), name
    open(d+'/probe/replies.rs','w').write(r); open(d+'/probe/ring.rs','w').write(g); shutil.copy(P+'/build.sh',d)
    out=subprocess.run(['bash',d+'/build.sh',T+'/target'],capture_output=True,text=True,check=True).stdout.strip()
    sizes=[]
    for o in sorted(os.listdir(out)):
        if o.startswith('replies.replies.') and o.endswith('.rcgu.o'):
            for l in subprocess.run(['nm','-S',out+'/'+o],capture_output=True,text=True).stdout.splitlines():
                p=l.split()
                if len(p)==4 and p[2] in 'tT' and 'Ror$u20$as$u20$serde_core..ser..Serialize' in p[3]: sizes.append(int(p[1],16))
    print('%-60s Ror::serialize sizes %s (node 115: 859 and 1186)'%(name,sorted(sizes)))
