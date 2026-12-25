"""Change one line of the Rust code at a time in a copy under work/mut and record which tests notice."""
import json,os,re,shutil,subprocess,sys
ROOT=os.getcwd(); M=ROOT+'/work/mut'
F='node115-fees'; A='action-dispatch'; H='hl-node'
S='node115-fees/src/selection.rs'; C='node115-fees/src/credit.rs'; T='node115-fees/src/rate_selection_triplets.rs'
D='node115-fees/src/daily_trial.rs'; Q='action-dispatch/src/fees.rs'; HF='hl-node/src/fee_tiers.rs'
FS='node115-fees/src/fill_settlement.rs'; DR='node115-fees/src/selection/driver.rs'; O='node115-fees/src/owned_scaling.rs'
MUT=[ # clause item, crates to test, file, old, new
('tier boundary',[F,H],S,'.find(|&i| total >= vip[i].ntl_cutoff / VIP_CUTOFF_DIVISOR)','.find(|&i| total > vip[i].ntl_cutoff / VIP_CUTOFF_DIVISOR)'),
('tier boundary: cutoff rounded up',[F,H],S,'.find(|&i| total >= vip[i].ntl_cutoff / VIP_CUTOFF_DIVISOR)','.find(|&i| total >= vip[i].ntl_cutoff.div_ceil(VIP_CUTOFF_DIVISOR))'),
('maker tier boundary',[F,H],S,'.find(|&i| lane0 >= mm_threshold(','.find(|&i| lane0 > mm_threshold('),
('maker tier reads both lanes',[F,H],S,'mm_index(t.mm, lane0, exchange_lane0)','mm_index(t.mm, total, exchange_lane0)'),
('stake tier boundary',[F,H],S,'if row.bps_of_max_supply_staked > level {','if row.bps_of_max_supply_staked >= level {'),
('window boundary: today counted',[F,H],S,'for back in 1..=days {','for back in 0..days {'),
('window boundary: 13 days',[F,H],S,'pub const WINDOW_DAYS: u32 = 14;','pub const WINDOW_DAYS: u32 = 13;'),
('window boundary: exchange total of 15 days',[H],HF,'let first = today.checked_sub(WINDOW_DAYS as i32)','let first = today.checked_sub(WINDOW_DAYS as i32 + 1)'),
('window boundary: exchange total counts today',[H],HF,'self.total_days.range(first..today)','self.total_days.range(first..=today)'),
('maker/taker lane swapped',[F,H],S,'usize::from(marker == side)','usize::from(marker != side)'),
('rebate row ignored for spot',[F,H],S,'        rates[3] = native_min(rates[3], t.mm[j].add);\n',''),
('stake discount applied to a rebate',[F,H],S,'if 0.0 < *rate {','if 0.0 != *rate {'),
('rollover: same day selects again',[F,H],HF,'_ => day(before_ms) < day(now_ms),','_ => day(before_ms) <= day(now_ms),'),
('rollover: date compared unsigned',[F],DR,'(previous.date.0 as i32) < self.date.0 as i32','previous.date.0 < self.date.0'),
('rollover: trial ends one day early',[F],D,'(today_packed as i32) > (end.get() as i32)','(today_packed as i32) >= (end.get() as i32)'),
('restart: keep fraction lost',[H],HF,'pair(s.level, s.factor)','pair(s.level, 1.0)'),
('restart: level lost',[H],HF,'pair(s.level, s.factor)','pair(0.0, s.factor)'),
('invalid table: first row of an unsorted volume table wins',[F,H],S,'    (0..vip.len())\n        .rev()\n        .find(|&i| total >= vip[i].ntl_cutoff / VIP_CUTOFF_DIVISOR)','    (0..vip.len())\n        .take_while(|&i| total >= vip[i].ntl_cutoff / VIP_CUTOFF_DIVISOR)\n        .last()'),
('invalid table: unsorted stake table read from the end',[F,H],S,'''        if row.bps_of_max_supply_staked > level {
            break;
        }
''','''        if row.bps_of_max_supply_staked > level {
            continue;
        }
'''),
('invalid table: NaN rate kept',[F,H],S,'if current.is_nan() || candidate < current {','if candidate < current {'),
('invalid table: infinite maker threshold',[F,H],S,'    if product.is_finite() {\n        product as u64\n    } else {\n        0\n    }','    product as u64'),
('overflow: carry not reported',[F],S,'''    a.checked_add(b).unwrap_or_else(|| {
        sink.report(OverflowKind::UnsignedAdd);
        u64::MAX
    })''','''    let _ = &sink;
    a.saturating_add(b)'''),
('overflow: fill amount cap off by one',[F],C,'let pre_div = if scaled_u > FILL_FEE_INPUT_CAP {','let pre_div = if scaled_u >= FILL_FEE_INPUT_CAP {'),
('failure order: scale before the credit',[F],C,'''    ledger.extra_credit(user, token_key, extra_credit_amount, sink);
    let scaled = rec.scale_x100()?;''','''    let scaled = rec.scale_x100()?;
    ledger.extra_credit(user, token_key, extra_credit_amount, sink);'''),
('failure order: rebate scaled before gross',[F],C,'''        let gross = self
            .gross
            .checked_mul(100)
            .ok_or(FeeScaleError::GrossOverflow)?;
        let rebate = self
            .rebate
            .checked_mul(100)
            .ok_or(FeeScaleError::RebateOverflow)?;''','''        let rebate = self
            .rebate
            .checked_mul(100)
            .ok_or(FeeScaleError::RebateOverflow)?;
        let gross = self
            .gross
            .checked_mul(100)
            .ok_or(FeeScaleError::GrossOverflow)?;'''),
('failure order: owned scaling, gross last',[F],O,'''        gross: scale(gross),
        rebate: scale(rebate),
''','''        rebate: scale(rebate),
        gross: scale(gross),
'''),
('ledger: share above 1.0 refused',[F],C,'pub const SECONDARY_SPLIT_MAX_FRAC: f64 = 1.01;','pub const SECONDARY_SPLIT_MAX_FRAC: f64 = 1.0;'),
('ledger: fee state U not credited',[F],FS,'        cell.u = add(cell.u, amount, sink);\n','        cell.u = add(cell.u, amount.saturating_sub(1), sink);\n'),
('ledger: remainder one unit short',[F],C,'            self.credit(*dest, key, remaining, sink);','            self.credit(*dest, key, remaining.saturating_sub(1), sink);'),
('quote: referral volume cap',[A,H],Q,'volume >> 8 <= 0x9502f8','volume >> 8 < 0x9502f8'),
('quote: reward volume cap',[A,H],Q,'if volume >> 11 > 0x2e90edc {','if volume >> 11 >= 0x2e90edc {'),
('quote: maker and taker lane swapped',[A,H],Q,'let lane = usize::from(!cross)','let lane = usize::from(cross)'),
('quote: trial difference from rounded fees',[A,H],Q,'finite_clamp_i64((original - rate).max(0.) * value).max(0) as u64','(finite_clamp_i64(original * value) - fee).max(0) as u64'),
('quote: zero rate',[A,H],Q,'let fraction = if rate == 0. { 0. } else { first / rate };','let fraction = first / rate;'),
('quote: builder charge order',[A,H],Q,'fee as f64 / 100_000. * notional as f64','fee as f64 * notional as f64 / 100_000.'),
('quote: reward does not displace the referral',[A,H],Q,'let referral = if !bid && fee > 0 && reward == 0 {','let referral = if !bid && fee > 0 {'),
('rounding: product rounded to nearest',[A],Q,'let fee = finite_clamp_i64(rate * value);','let fee = finite_clamp_i64((rate * value).round());'),
]
ENV={**os.environ,'CARGO_INCREMENTAL':'0','CARGO_BUILD_JOBS':'4','CARGO_NET_OFFLINE':'true'}
ARGS={F:[[]],A:[['--lib']],H:[['--lib'],['--test','trades']]}
def run(crate):
    failed=[];n=0;err=''
    for a in ARGS[crate]:
        r=subprocess.run(['cargo','+1.95.0','test','--offline','--no-fail-fast','--target-dir',f'{M}/t-{crate}',*a],cwd=f'{M}/src/{crate}',env=ENV,capture_output=True,text=True)
        n+=sum(int(x) for x in re.findall(r'(\d+) passed',r.stdout)); cur=''
        for l in (r.stdout).splitlines():
            m=re.match(r'test (.*) \.\.\. FAILED',l)
            if m: failed.append(m[1])
        if r.returncode and not re.search(r'test result: FAILED',r.stdout): err=r.stderr[-1500:]
    return n,sorted(set(failed)),err
# hl-node takes minutes per change, so its tests run for its own file and for these changes only.
NODE={'tier boundary','maker tier boundary','stake tier boundary','window boundary: today counted','maker/taker lane swapped','quote: maker and taker lane swapped','quote: referral volume cap'}
def main():
    only=sys.argv[1:]
    if not os.path.isdir(M+'/src'):
        os.makedirs(M,exist_ok=True); shutil.copytree(ROOT+'/src',M+'/src',symlinks=True)
        for x in ('research','artifacts','tools','provenance','docs'): os.symlink(ROOT+'/'+x,M+'/'+x)
        for x in ('Cargo.toml','rust-toolchain.toml'):
            if os.path.exists(ROOT+'/'+x): shutil.copy(ROOT+'/'+x,M)
    out='work/r/mutations.json'; res=json.load(open(out)) if os.path.exists(out) else {}
    for c in (F,A,H):
        if 'baseline '+c not in res:
            res['baseline '+c]=run(c); print('baseline',c,res['baseline '+c],flush=True); json.dump(res,open(out,'w'),indent=1)
    for f in {m[2] for m in MUT}: shutil.copy(f'{ROOT}/src/{f}',f'{M}/src/{f}')
    for item,crates,f,old,new in MUT:
        if H in crates and f!=HF and item not in NODE: crates=[c for c in crates if c!=H]
        if f==HF: crates=[H]
        if item in res or (only and item not in only): continue
        p=f'{M}/src/{f}'; s=open(p).read()
        if s.count(old)!=1: print('BAD PATTERN',item,s.count(old),flush=True); continue
        open(p,'w').write(s.replace(old,new)); r={}
        try:
            for c in crates: r[c]=run(c)
        finally: open(p,'w').write(s)
        base={c:set(res['baseline '+c][1]) for c in crates}
        res[item]={'file':f,'old':old,'new':new,'noticed':{c:[x for x in r[c][1] if x not in base[c]] for c in crates},'passed':{c:r[c][0] for c in crates},'error':{c:r[c][2] for c in crates if r[c][2]}}
        print(item,{c:(len(v),v[:4]) for c,v in res[item]['noticed'].items()},res[item]['error'],flush=True); json.dump(res,open(out,'w'),indent=1)
main()
