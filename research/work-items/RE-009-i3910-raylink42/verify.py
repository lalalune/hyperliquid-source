"""Replay both forecasts, recompute all controls and verify exact #115 comparisons."""
import argparse
import csv
from model import (P, ROOT, PREFIX, WORK, SCOPE, DIGEST, Path, read, sha, check_file, dump,
                   require, projected, source, lookup, Counter, destination, field, build_models,
                   roots, struct, word)
from byte_progress import compare
from disclose import actual, authenticate
from forecast import forecast
from boolean import refine
from controls import controls

SECOND = 'e1dd32d238ce7844ead5e2f9a78b44931ecc3f74f4c4fcd806516e17d4eff7d1'


def validate_sources():
    authenticate()
    require(sha((P/'SECOND.sha256').read_bytes())==SECOND,'revision seal')
    for name,base in [('SECOND.sha256',P),('SOURCES.sha256',ROOT)]:
        for entry in (P/name).read_text().splitlines():
            digest,path = entry.split('  ')
            require(sha((base/path).read_bytes())==digest,'source hash '+path)
    check_file('models.json',dump(build_models()))


def registry_and_reach():
    found = {}
    for shard in ('fp-abci','abci-p02','abci-root-thunk-visitors'):
        for row in read(ROOT/'research/byte-windows'/(shard+'.json'))['windows']:
            if row['target']=='node115' and row['start'] in SCOPE:
                require(row['start'] not in found,'double booking')
                found[row['start']] = row
    require(set(found)==set(SCOPE),'registry')
    events = {a:[] for a in SCOPE}
    for name,columns in [('slots',['visit','terminal','constructor']),('nested',['visit','create'])]:
        with (WORK/'RE-009-i3910-rayon41'/(name+'.tsv')).open() as f:
            for i,ref in enumerate(csv.DictReader(f,delimiter='\t'),start=2):
                for col in columns:
                    value = ref[col]
                    if value.startswith('0x') and int(value,16) in events:
                        events[int(value,16)].append([name,i,col])
    require(all(events.values()),'disconnected subject')
    return found,events


def perturb(final,target,fields):
    require(not compare(final[1:]+final[:1],target,[])['raw_equal'],'rotated comparison')
    try:
        compare(final[:-1],target,[])
    except ValueError as e:
        require('extent' in str(e),'unexpected error')
    else:
        raise ValueError('accepted truncated body')
    data = bytearray(final)
    for i in range(len(final)):
        data[i] ^= 1
        require(compare(data,target,[])['raw_difference_offsets']==[i],'bit flip')
        data[i] ^= 1
    for f in fields:
        i = f['offset']
        for diff in (-1,1):
            struct.pack_into('<i',data,i,word(final,i)+diff)
            require(not compare(data,target,[])['relocation_qualified'],'shifted endpoint')
        data[i:i+4]=final[i:i+4]


def verify(save=False,proposal=None):
    validate_sources()
    first,plan = forecast()
    final,correction = refine()
    require(correction['initial']==sha(first),'wrong revision base')
    controls(save)
    # Target comparisons and reverse reach references begin only after the forecasts.
    image = actual()
    active,events = registry_and_reach()
    current,answers = [],[]
    fields = ['function\toffset\tELF\taddend\trole\trule\tendpoint\tindirect\tprior_mask']
    stats,kinds = Counter(),Counter()
    codes = roots()
    for prior,info in zip(read(P/'previous.json'),plan['windows'],strict=True):
        a,n,i = prior['start'],info['length'],info['offset']
        require(hex(a)==info['start'] and n==SCOPE[a] and i==stats['bytes'],'extent')
        require(prior['component']=='abci' and prior['target']=='node115','changed owner')
        target = image.body(a,n)
        early,new = first[i:i+n],final[i:i+n]
        require(prior['target_body_sha256']==sha(target) and info['digest']==sha(early),'digest')
        old,rel = source(prior),lookup(prior)[1]
        require(projected(new,rel)==projected(old,rel),'changed non-masked byte')
        before = compare(old,target,rel)
        first_result = compare(early,target,[])
        result = compare(new,target,[])
        require(before['relocation_qualified'] and not before['raw_equal'],'prior comparison')
        require(result['raw_equal'] and not result['relocation_bytes'],'result')
        rejected = []
        native = codes[a]['fields']
        residual = {f['offset']:field(f) for f in rel}
        require(len(residual)==len(rel) and all(r in list(map(field,native)) for r in residual.values()),
                'invalid mask')
        for f,entry in zip(native,info['fields'],strict=True):
            k = f['offset']
            kinds[f['kind']]+=1
            require(field(f)==field(entry) and destination(early,a,k)==int(entry['operand'],16),
                    'original forecast')
            role,rule,endpoint = entry['role'],entry['rule'],entry['operand']
            if (a,k)==(int(correction['source'],16),int(correction['offset'],16)):
                require(entry['operand']==correction['first'],'wrong first endpoint')
                role,rule,endpoint = 'oaw','boolean',correction['selected']
            require(destination(new,a,k)==int(endpoint,16),'revised operand')
            if early[k:k+4]!=target[k:k+4]:
                rejected.append(hex(k))
            fields.append('\t'.join(map(str,(hex(a),hex(k),f['kind'],f['addend'],role,rule,
                                            endpoint,entry['points_to'] or '-',int(k in residual)))))
        require(rejected==([correction['offset']] if hex(a)==correction['source'] else []),
                'first rejection pattern')
        perturb(new,target,native)
        stats.update(dict(bytes=n,prior_raw=before['raw_equal_bytes'],prior_masks=len(rel),
                          prior_masked_bytes=before['relocation_bytes'],initial_raw=first_result['raw_equal_bytes'],
                          initial_fields=len(native)-len(rejected),initial_bodies=int(first_result['raw_equal']),
                          revised_raw=result['raw_equal_bytes'],revised_fields=len(native),revised_bodies=1))
        item = dict(id=prior['id'],start=hex(a),end=hex(a+n),offset=i,length=n,reach=events[a],
                    compiler=codes[a]['source'],fields=len(native),remaining_masks=[],
                    target_sha256=sha(target),prior_sha256=sha(old),first_sha256=sha(early),
                    placed_sha256=sha(new),prior=before,first=first_result,rejected=rejected,final=result)
        current.append(item)
        row = dict(prior,prior_candidate=prior,evidence=PREFIX+'/comparison.json',
                   source=dict(path=PREFIX+'/placed.bin',encoding='binary',offset=i,
                               length=n,body_sha256=sha(new)))
        row.pop('relocations')
        require(active[a]==prior or active[a]==row,'different registry history '+row['id'])
        answers.append(row)
        print(hex(a),prior['id'],before['raw_equal_bytes'],first_result['raw_equal_bytes'],
              result['raw_equal_bytes'],'/',n,'fields',len(native),'retired',len(rel))
    require(list(stats.values())==[15175,14259,233,932,15173,267,21,15175,268,22],'totals')
    require(kinds=={2:108,4:51,9:109},'x86_64 relocations')
    probes = dict(low_bit_flips=stats['bytes'],endpoint_shifts=2*stats['revised_fields'],
                  rotations=len(current),truncations=len(current))
    data = dict(target_sha256=DIGEST,counts=dict(stats),kinds=dict(kinds),rejected_controls=probes,
                forecast=plan['sha256'],corrected=sha(final),masks=0,
                inputs={f:sha((P/f).read_bytes()) for f in ('SECOND.sha256','SOURCES.sha256',
                       'previous.json','controls.json','forecast.json','boolean.json')},records=current)
    check_file('fields.tsv',('\n'.join(fields)+'\n').encode(),save)
    check_file('comparison.json',dump(data),save)
    evidence={PREFIX+'/'+f:sha((P/f).read_bytes()) for f in ('placed.bin','comparison.json')}
    proposed = dump(dict(evidence_sha256=evidence,windows=answers))
    if proposal:
        check_file(proposal.resolve(),proposed,save)
    print('node115',DIGEST)
    print(dict(stats),'residual masks',0)
    print('ELF kinds',dict(kinds),'rejected',probes)
    print('proposal sha256',sha(proposed))


if __name__=='__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--save',action='store_true')
    parser.add_argument('--proposal',type=Path)
    verify(**vars(parser.parse_args()))
