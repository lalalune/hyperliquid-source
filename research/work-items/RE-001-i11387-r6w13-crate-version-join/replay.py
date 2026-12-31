#!/usr/bin/env python3
"""MIT. Offline #115 evidence join; never executes captured or built programs."""
import argparse
from collections import Counter, defaultdict
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import re
import struct
import tomllib
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
TARGET = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
BASE = 'research/work-items/'
AUDIT = BASE + 'RE-002-i3929-rr03-public-deps-and-syslibs-audit/audit.json'
PLAN = BASE + 'RE-002-node115-build-plan/build-plan.json'
JSON_SITES = BASE + 'RE-002-node115-serde-json-release-sites/comparison.json'
INDEX_SITES = BASE + 'RE-002-node115-indexmap-version-link/linked-comparison.json'
CENSUSES = [BASE + n + '/census.json' for n in [
 'RE-002-node115-rust-vendor-wave5-census',
 'RE-002-node115-thinlto-std-vendor-census',
 'RE-002-node115-rust-vendor-wave7-census',
 'RE-002-node115-thinlto-wave2-census',
 'RE-002-node115-rust-tls-runtime-census',
 'RE-002-node115-rust-vendor-wave6-census',
 'RE-002-node115-concrete-crates-wave17-census',
 'RE-002-i3929-http-crypto-vendor-wave1',
 'RE-002-i3929-h2-hyper-vendor-wave2',
 'RE-002-i3929-h2-tracing-log-census',
 'RE-002-i3929-hyper-tokio-tracing-log-census',
 'RE-002-i3929-hyper-fork-tracing-log-census']]


def digest(b):
    return sha256(b).hexdigest()


def need(ok, why):
    if not ok:
        raise ValueError(why)


def check_hash(data, expected):
    need(digest(data) == expected, 'byte witness digest')


def derive():
    inputs = {}
    def read(p):
        path = ROOT / p
        need(path.resolve().is_relative_to(ROOT), 'outside repository')
        b = path.read_bytes()
        inputs[p] = digest(b)
        return b
    def js(p):
        return json.loads(read(p))
    image = read('artifacts/node/115/hl-node')
    need(digest(image) == TARGET, 'target digest')
    elf = ELFFile(BytesIO(image))
    ro = elf.get_section_by_name('.rodata')
    relro = elf.get_section_by_name('.data.rel.ro')
    text = elf.get_section_by_name('.text')
    def va_bytes(va, n):
        for s in (ro, relro, text):
            if s['sh_addr'] <= va and va + n <= s['sh_addr'] + s['sh_size']:
                off = s['sh_offset'] + va - s['sh_addr']
                return image[off:off+n]
        raise ValueError('unmapped VA')
    # Exact path slices from Rust Location descriptors, not concatenated strings.
    locs = defaultdict(list)
    for r in elf.get_section_by_name('.rela.dyn').iter_relocations():
        a, dest = r['r_offset'], r['r_addend']
        if r['r_info_type'] != 8 or not relro['sh_addr'] <= a <= relro['sh_addr'] + relro['sh_size'] - 24:
            continue
        zero, n, line, col = struct.unpack('<QQII', va_bytes(a, 24))
        if zero or not 1 <= n <= 512 or not line or not col or not ro['sh_addr'] <= dest <= ro['sh_addr'] + ro['sh_size'] - n:
            continue
        raw = va_bytes(dest, n)
        m = re.fullmatch(rb'/home/ubuntu/hl/code_Mainnet/(z_vendor|z_forks)/([^/]+)/(.+\.rs)', raw)
        if m and b'\0' not in raw:
            kind, directory, file = (x.decode() for x in m.groups())
            locs[kind, directory].append({'file':file, 'line':line, 'column':col,
                'descriptor_va':hex(a), 'path_va':hex(dest)})
    paths = defaultdict(list)
    for m in re.finditer(rb'/home/ubuntu/hl/code_Mainnet/z_vendor/([A-Za-z0-9_.+-]+)/', ro.data()):
        paths[m[1].decode()].append({'file_offset':hex(ro['sh_offset']+m.start()),
            'literal':m[0].decode()})
    audit = js(AUDIT)
    need(audit['target_sha256'] == TARGET, 'audit target')
    directories = {r['directory'] for r in audit['z_vendor_crates']}
    need(len(directories) == 131 and directories == set(paths), '131-directory universe')
    lock = tomllib.loads(read('src/hl-node/Cargo.lock').decode())
    locked = defaultdict(set)
    for p in lock['package']:
        locked[p['name']].add(p['version'])
    # Checkout source availability, not inferred target dependencies/features.
    local = defaultdict(list)
    for p in sorted((ROOT/'src').glob('*/vendor/*/Cargo.toml')):
        d = tomllib.loads(p.read_text())
        pkg = d.get('package', {})
        if isinstance(pkg.get('version'), str):
            name = pkg.get('name')
            if name in {r['crate'] for r in audit['z_vendor_crates']}:
                relative = str(p.relative_to(ROOT)); read(relative)
                local[name].append({'version':pkg['version'], 'manifest':relative,
                    'declared_features':sorted(d.get('features', {})),
                    'license':pkg.get('license')})
    # At most one target-hash witness per candidate/version/census. Matching a
    # body records compatibility; it does not distinguish neighboring releases.
    candidates = defaultdict(list)
    profiles = []
    fork_witnesses = []
    seen = set()
    for path in CENSUSES:
        d = js(path)
        target = d.get('target_sha256') or d.get('target', {}).get('sha256')
        need(target == TARGET, 'census target')
        profiles.append({'packet':path, 'toolchain':d.get('toolchain'), 'profile':d.get('profile'),
                         'status':'recorded_rebuild_context_not_target_flags'})
        for i, r in enumerate(d.get('records', d.get('windows', []))):
            crate = r.get('crate')
            versions = r.get('candidate_versions') or ([r['crate_version']] if r.get('crate_version') else [])
            if crate not in {r['crate'] for r in audit['z_vendor_crates']} or not versions:
                continue
            isfork = any('/z_forks/' in x for x in r.get('locations', [])) or 'hyper-fork-tracing' in path
            key = (crate, tuple(versions), isfork, any('/z_vendor/' in x for x in r.get('locations', [])))
            if key in seen:
                continue
            seen.add(key)
            start, end = r['start'], r['end']
            check_hash(va_bytes(start, end-start), r['target_body_sha256'])
            w = {'packet':path, 'record_index':i, 'versions':versions,
                 'start_va':hex(start), 'end_va':hex(end), 'target_body_sha256':r['target_body_sha256'],
                 'verification':'target_body_hash_only; prior source comparison not rerun',
                 'source_body_sha256':r.get('source_body_sha256'),
                 'prior_raw_equal':r.get('raw_equal'),
                 'prior_match_tier':r.get('match_tier'),
                 'attribution':'fork' if isfork else ('vendor_location' if any('/z_vendor/' in x for x in r.get('locations', [])) else 'census_attribution_unseparated'),
                 'locations':r.get('locations', []), 'status':'candidate_not_exact_version'}
            if isfork:
                fork_witnesses.append(dict(crate=crate, **w))
            else:
                candidates[crate].append(w)
    prior_json = js(JSON_SITES)
    need(prior_json['target_sha256'] == TARGET, 'serde sites target')
    current_sites = {(x['file'],x['line'],x['column']) for x in locs['z_vendor','serde_json']}
    prior_sites = {(x['file'],x['line'],x['column']) for x in prior_json['sites']}
    need(current_sites == prior_sites and len(current_sites) == 59, 'serde locations')
    for s in prior_json['sites']:
        actual = sorted([int(x['descriptor_va'],16),int(x['path_va'],16)] for x in locs['z_vendor','serde_json'] if (x['file'],x['line'],x['column']) == (s['file'],s['line'],s['column']))
        need(actual == s['descriptors'], 'serde descriptor identity')
    # Extend archived source-position test to every presently vendored serde_json.
    source_tests = []
    for source in local['serde_json']:
        root = Path(source['manifest']).parent
        files = {s['file']:read(str(root/s['file'])).decode().splitlines() for s in prior_json['sites']}
        bad, unequal = [], []
        for i,s in enumerate(prior_json['sites']):
            lines = files[s['file']]
            line = lines[s['line']-1] if s['line'] <= len(lines) else ''
            if s['column'] > len(line) or line[s['column']-1].isspace(): bad.append(i)
            if digest(line.encode()) != s['line_sha256']: unequal.append(i)
        source_tests.append({'crate':'serde_json','version':source['version'],'manifest':source['manifest'],
            'sites':59, 'occupied':59-len(bad), 'reference_lines_equal':59-len(unequal),
            'missing_or_blank_indices':bad, 'different_line_indices':unequal})
    index = js(INDEX_SITES)
    need(index['target_sha256'] == TARGET, 'indexmap target')
    markers = index['releases']['2.10.0']['markers']
    for s in markers:
        actual = sorted(int(x['descriptor_va'],16) for x in locs['z_vendor','indexmap'] if (x['file'],x['line'],x['column']) == (s['file'],s['line'],s['column']))
        need(actual == s['addresses'], 'indexmap descriptors')
    # Match the entire reference line, and find its actual location in each
    # locally available release. Hashes preserve evidence without copying source.
    reference = next(x for x in local['indexmap'] if x['version']=='2.10.0')
    refroot = Path(reference['manifest']).parent
    reference_lines = [read(str(refroot/s['file'])).decode().splitlines()[s['line']-1] for s in markers]
    for source in local['indexmap']:
        root = Path(source['manifest']).parent
        rows=[]
        for s,line in zip(markers, reference_lines):
            present = (ROOT/root/s['file']).is_file()
            lines = read(str(root/s['file'])).decode().splitlines() if present else []
            hits = [i+1 for i,v in enumerate(lines) if v == line]
            rows.append({'file':s['file'], 'target_line':s['line'], 'column':s['column'],
                'reference_line_sha256':digest(line.encode()), 'candidate_line_numbers':hits, 'source_file_present':present,
                'same_line':s['line'] in hits})
        source_tests.append({'crate':'indexmap','version':source['version'],'manifest':source['manifest'],
            'sites':4,'reference_lines_at_target_coordinates':sum(r['same_line'] for r in rows),'markers':rows})
    rows=[]
    for a in audit['z_vendor_crates']:
        name, directory = a['crate'], a['directory']
        label = a['version_in_path']
        status, versions, basis = 'missing', [], 'No release-discriminating evidence in joined inputs; body candidates are not unique release proof.'
        if label:
            status, versions, basis = 'exact', [label], 'Exact embedded directory version label; modified vendor source remains possible.'
        if directory == 'serde_json':
            status, versions, basis = 'range', [r['version'] for r in prior_json['releases'] if not r['missing_or_blank']], 'Finite tested compatible set, not an exhaustive bound; 59 source positions plus archived compiler comparisons do not distinguish these four.'
        if directory == 'indexmap':
            status, versions, basis = 'range', ['2.10.0'], 'Only compatible release among nine archived releases and current local marker tests; untested releases and edits remain possible.'
        row={'directory':directory,'crate':name,'version_status':status,'versions':versions,'basis':basis,
             'constraint_scope':('embedded_version_label' if status=='exact' else 'tested_compatibility_set' if status=='range' else 'unresolved'),
             'prior_audit_coverage':{'windows_approx':a['matched_text_windows_approx'],'bytes_approx':a['matched_text_bytes_approx'],'scope':'historical audit attribution; not replayed coverage'},
             'full_source_release_identity':'unresolved','path_witness':paths[directory][0],
             'location_count':len(locs['z_vendor',directory]),
             'location_example':next(iter(locs['z_vendor',directory]),None),
             'target_features':{'status':'missing','reason':'Cargo feature closure is not encoded by a lock; harness feature selections below are rebuild evidence only.'},
             'hl_node_lock_versions':sorted(locked[name]),
             'lock_assessment':('missing' if not locked[name] else ('compatible_candidate_present' if set(versions)&locked[name] else 'conflicts_with_recorded_constraint')) if versions else 'unconstrained',
             'available_sources':local[name], 'build_candidates':[dict(w, directory_binding=('exact_path' if any('/z_vendor/'+directory+'/' in x for x in w['locations']) else 'package_name_only'), embedded_label_in_candidates=(label in w['versions'] if label else None)) for w in candidates[name]],
             'prior_audit_status':a['status']}
        rows.append(row)
    plan=js(PLAN)
    stamps=[s for s in elf.get_section_by_name('.comment').data().decode().split('\0') if s]
    need(stamps == next(f['value'] for f in plan['fields'] if f['field']=='toolchain.stamps'), 'compiler stamps')
    needed=sorted(t.needed for t in elf.get_section_by_name('.dynamic').iter_tags() if t.entry.d_tag=='DT_NEEDED')
    need(needed==next(f['value'] for f in plan['fields'] if f['field']=='link.shared_dependencies'), 'shared dependencies')
    # Retain feature declarations from actual census manifests, not guessed cfgs.
    manifests=[]
    for path in CENSUSES:
        parent=(ROOT/path).parent
        for m in sorted(parent.rglob('Cargo.toml')):
            relative=str(m.relative_to(ROOT)); d=tomllib.loads(read(relative).decode())
            deps={}
            for group in ('dependencies','build-dependencies','dev-dependencies'):
                for name,spec in d.get(group,{}).items():
                    if name in {r['crate'] for r in rows}:
                        deps[name]=spec
            if deps: manifests.append({'manifest':relative,'dependencies':deps,'profile':d.get('profile',{}), 'scope':'declared_only_not_resolved_feature_union'})
    for row in rows:
        row['build_feature_evidence'] = [{'manifest':m['manifest'], 'declaration':m['dependencies'][row['crate']]} for m in manifests if row['crate'] in m['dependencies']]
    result={'schema':1,'task':'RE-001','issues':[11387,3929],'target_sha256':TARGET,
        'universe':'131 z_vendor directories (duplicate package names retained)',
        'summary':dict(Counter(r['version_status'] for r in rows)), 'rows':rows,
        'hyper_fork':{'directory':'z_forks/hyper-fork','locations':len(locs['z_forks','hyper-fork']), 'candidate_base':'0.14.16','exact_revision':'missing','witnesses':fork_witnesses},
        'build':{'observed_compiler_stamps':stamps,'observed_dt_needed':needed,
                 'prior_plan':PLAN,'profiles':profiles,'feature_declarations':manifests,
                 'unresolved':['original lock','resolved feature unions','profile overrides','full source identity']},
        'source_position_tests':source_tests,'inputs':inputs}
    return result


def validate(result):
    need(result['target_sha256']==TARGET,'table target')
    rows=result['rows']; need(len(rows)==131 and len({r['directory'] for r in rows})==131,'table universe')
    for r in rows:
        need(r['version_status'] in ('exact','range','missing'),'invalid status')
        need(r['full_source_release_identity']=='unresolved','unjustified source identity')
        if r['version_status']=='exact':
            need(len(r['versions'])==1 and r['directory'].endswith('-'+r['versions'][0]),'unsupported exact claim')
        need(all(w['attribution']!='fork' for w in r['build_candidates']),'fork conflation')
    need(next(r for r in rows if r['directory']=='serde_json')['version_status']=='range','serde overclaim')


def controls(result):
    import copy
    mutations=[('drop crate',lambda d:d['rows'].pop()),
               ('wrong digest',lambda d:d.update(target_sha256='0'*64)),
               ('unsupported exact',lambda d:next(r for r in d['rows'] if r['directory']=='serde_json').update(version_status='exact')),
               ('fork conflation',lambda d:d['rows'][0]['build_candidates'].append({'attribution':'fork'})),
               ('full identity overclaim',lambda d:d['rows'][0].update(full_source_release_identity='exact'))]
    witness=(ROOT/'artifacts/node/115/hl-node').read_bytes()[0x430400:0x430440]
    changed=bytearray(witness); changed[0]^=1
    try:check_hash(changed,digest(witness))
    except ValueError:print('REJECTED one-byte target witness corruption', flush=True)
    else:raise ValueError('byte corruption accepted')
    for label,mutate in mutations:
        d=copy.deepcopy(result); mutate(d)
        try:validate(d)
        except ValueError: print('REJECTED',label, flush=True)
        else:raise ValueError('control accepted: '+label)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--write',action='store_true')
    args=parser.parse_args()
    result=derive();validate(result);controls(result)
    data=(json.dumps(result,sort_keys=True,indent=2)+'\n').encode()
    # measurements.json is the original (3c71fd8fad) result, pinned by other
    # packets; replays compare against the re-measurement at origin/main 0d3bec25ac.
    out=HERE/'measurements-0d3bec25ac.json'
    if args.write:out.write_bytes(data)
    if out.read_bytes()!=data:
        # src/hl-node/Cargo.lock is a moving input. Everything else must still be
        # byte-identical; lock-only differences are reported, not hidden.
        # Input digests of other moving repository files (build plan, audit) are
        # reported too; every value derived from them must still be identical.
        LOCK='src/hl-node/Cargo.lock'
        def unlock(d):
            d=json.loads(json.dumps(d)); d.pop('inputs')
            for row in d['rows']:row.pop('hl_node_lock_versions');row.pop('lock_assessment')
            return d
        recorded=json.loads(out.read_bytes())
        need(unlock(recorded)==unlock(result),'measurements drift')
        need(set(recorded['inputs'])==set(result['inputs']),'input set drift')
        for path in sorted(result['inputs']):
            if recorded['inputs'][path]!=result['inputs'][path]:
                print('LOCK DRIFT' if path==LOCK else 'INPUT DRIFT',path,recorded['inputs'][path][:12],'->',result['inputs'][path][:12], flush=True)
        old={r['directory']:r for r in recorded['rows']}
        for row in result['rows']:
            o=old[row['directory']]
            if (o['hl_node_lock_versions'],o['lock_assessment'])!=(row['hl_node_lock_versions'],row['lock_assessment']):
                print('LOCK ROW',row['directory'],o['hl_node_lock_versions'],o['lock_assessment'],'->',row['hl_node_lock_versions'],row['lock_assessment'], flush=True)
    print('PASS', TARGET, result['summary'], '131/131 directories', flush=True)
    for r in result['source_position_tests']:
        print('SOURCE',r['crate'],r['version'],{k:v for k,v in r.items() if k in ('occupied','reference_lines_equal','reference_lines_at_target_coordinates','sites')}, flush=True)
    print('INPUTS',len(result['inputs']),'MEASUREMENTS',digest(data), flush=True)

if __name__=='__main__':main()
