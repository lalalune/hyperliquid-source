"""Compare the frozen forecast against #115. Report rejected sites without exposing their values."""
from model import (P, ROOT, DIGEST, sha, require, read, uc, source, lookup, projected, Counter)
import sys

FROZEN='6c40520346f3c5ae276c2a1fef3cc0069e774a80eb76bfd6756afe5199d92706'


def authenticate():
    seal = (P/'FROZEN.sha256').read_bytes()
    require(sha(seal)==FROZEN,'forecast seal')
    for item in seal.decode().splitlines():
        digest,name = item.split('  ')
        require(sha((P/name).read_bytes())==digest,'changed '+name)


def actual():
    image = (ROOT/uc.TARGET).read_bytes()
    require(sha(image)==DIGEST, 'artifact')
    return uc.Image(image)


def audit():
    authenticate()
    plan = read(P/'forecast.json')
    predicted = (P/'forecast.bin').read_bytes()
    require(sha(predicted)==plan['sha256'],'forecast')
    image = actual()
    stats = Counter()
    for row,info in zip(read(P/'previous.json'),plan['windows'],strict=True):
        a,n = row['start'], info['length']
        start = info['offset']
        new = predicted[start:start+n]
        require(info['start']==hex(a) and len(new)==n and info['digest']==sha(new),'forecast window')
        old = source(row)
        target = image.body(a,n)
        require(sha(target)==row['target_body_sha256'],'target window')
        fields = lookup(row)[1]
        require(projected(new,fields)==projected(old,fields)==projected(target,fields),'outside prior fields')
        missing = [f['offset'] for f in info['fields'] if
                   new[f['offset']:f['offset']+4]!=target[f['offset']:f['offset']+4]]
        stats.update(dict(correct=len(info['fields'])-len(missing),total=len(info['fields']),
                          prior=sum(x==y for x,y in zip(old,target)),
                          raw=sum(x==y for x,y in zip(new,target)),full=int(not missing)))
        print(hex(a),len(info['fields'])-len(missing),'/',len(info['fields']),'rejected',list(map(hex,missing)))
    print(dict(stats))


if __name__=='__main__':
    audit()
