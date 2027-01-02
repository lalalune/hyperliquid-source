from pathlib import Path
import subprocess,sys
h=Path(sys.argv[1])
subprocess.run([sys.executable,'-B','research/work-items/RE-001-foundation-map-json/stage.py',h],check=True)
p=h/'l/src/lib.rs'
s=p.read_text(encoding="utf-8")
mark='#[inline(never)]\npub fn exercise_all(b: &[u8]) {'
assert s.count(mark)==1
p.write_text(s.replace(mark,'''#[derive(De)]
pub enum StakingLink {
    Requested { staking_user: User },
    TradingUser { staking_user: User },
    StakingUser { trading_user: User },
}
#[derive(De)]
pub struct DelayedAction {
    user: User,
    action: String,
    is_frontend: bool,
    expires_after: Option<u64>,
}
#[inline(never)]
pub fn exercise_all(b: &[u8]) {
    use_it::<L1Map<User, StakingLink>>(b);
    use_it::<L1Map<Time, Vec<DelayedAction>>>(b);
    use_it::<Vec<(Time, Vec<DelayedAction>)>>(b);
    use_it::<Vec<(User, StakingLink)>>(b);
    walk::<User, StakingLink>(std::hint::black_box(Default::default()));
    walk::<Time, Vec<DelayedAction>>(std::hint::black_box(Default::default()));'''), encoding="utf-8")
if '--control' not in sys.argv:
    ref=Path('research/work-items/RE-005-i3912-l1map-rmp-visitors-2/harness/l/src')
    model=(ref/'misc.rs').read_text(encoding="utf-8")
    model=model[model.index('/// Stand-in for the action enum'):model.index('#[derive(De)] pub struct ActionDelayer')]
    model=model.replace('include!("action_variants.rs");',(ref/'action_variants.rs').read_text(encoding="utf-8")).replace('AlloyB256','Hash32')
    if '--flat' not in sys.argv:
        # Keep the 226 tags and the 240-byte maximum. Give some arms
        # nontrivial cleanup, without asserting a recovered payload.
        tags = (ref/'action_variants.rs').read_text(encoding="utf-8").split('{')[1].split('}')[0].split()
        assert len(tags) == 226
        variants = [f'{tag}([u64; 29])' for tag in tags]
        for i, payload in enumerate(['String', 'Vec<User>', 'BTreeMap<User, String>',
                                     'Vec<Vec<String>>', 'Vec<Withdrawal>'], 135):
            variants[i] = f'{tags[i]}({payload})'
        model = 'pub enum Action { ' + ', '.join(variants) + ' }\n' + model[model.index("impl<'de> Deserialize"):]
    s=p.read_text(encoding="utf-8")
    s=s[:s.index('#[derive(De)]\npub struct DelayedAction')] + model + '''
const _: () = {
    assert!(std::mem::size_of::<DelayedAction>() == 0x148);
    assert!(std::mem::offset_of!(DelayedAction, action) == 0x10);
    assert!(std::mem::offset_of!(DelayedAction, broadcaster) == 0x125);
    assert!(std::mem::size_of::<(User, StakingLink)>() == 41);
};
''' + s[s.index(mark):]
    if '--flat' not in sys.argv:
        s=s.replace("    use_it::<Vec<(Time, Vec<DelayedAction>)>>(b);", """    contexts::<Action>(b);
    use_it::<Action>(b);
    use_it::<Vec<DelayedAction>>(b);""")
    p.write_text(s, encoding="utf-8")
