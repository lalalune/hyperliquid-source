use dex_registry::registry::{
    admission::{Admission, AdmissionError::*},
    asset::{AssetMetadata, AssetRecord},
    oracle::Clearinghouse,
    Pdi,
};
fn row(name: &[u8]) -> AssetRecord {
    AssetRecord {
        name: name.to_vec(),
        key: 1,
        flag: 1,
        decimals: 3,
    }
}
fn state() -> Clearinghouse<AssetMetadata> {
    Clearinghouse {
        metadata: AssetMetadata {
            pdi: Pdi(3),
            records: vec![],
        },
        tracked: Some(Default::default()),
        overrides: None,
        oracle: vec![],
    }
}
fn main() {
    let elf = std::fs::read("artifacts/node/115/hl-node").unwrap();
    let mut s = state();
    let mut m = state();
    let mut rules = Admission {
        kind: 0,
        require_flag: true,
        prefix: "xyz",
    };
    for kind in 0..4 {
        rules.kind = kind;
        let start = 0x4575a0 + 8 * usize::from(kind);
        let n = usize::from_le_bytes(elf[start..start + 8].try_into().unwrap());
        s.metadata.records.resize(n - 1, row(b""));
        assert_eq!(s.check_asset(&m, rules, b"xyz:A", 1, 42), Ok([0, 1]));
        assert_eq!(s.check_asset(&m, rules, &[0; 101], 0, 42), Err(CrossMargin));
        s.metadata.records.push(row(b""));
        assert_eq!(
            s.check_asset(&m, rules, &[0; 101], 0, 42),
            Err(TrackedLimit)
        );
        println!("kind {kind} limit {n} precedence ok");
    }
    rules.kind = 4;
    assert_eq!(
        s.check_asset(&m, rules, b"", 0, 42),
        Err(UnsupportedKind(4))
    );
    s.tracked = None;
    s.metadata.records.resize(9999, row(b""));
    assert_eq!(s.check_asset(&m, rules, &[0; 101], 0, 42), Ok([0, 42]));
    s.metadata.records.push(row(b""));
    assert_eq!(s.check_asset(&m, rules, b"", 0, 42), Err(UntrackedLimit));
    s = state();
    rules.kind = 0;
    rules.require_flag = false;
    for (name, err) in [
        ("xy", Prefix),
        ("xyz-A", Prefix),
        ("xyz:", SuffixLength),
        ("xyz:123456789!", SuffixLength),
        ("xyz:é", Character),
        ("xyz:😀", Character),
    ] {
        assert_eq!(s.check_asset(&m, rules, name.as_bytes(), 0, 42), Err(err));
    }
    let long = "x".repeat(90);
    rules.prefix = &long;
    let mut name = format!("{}:123456789", rules.prefix);
    assert_eq!(s.check_asset(&m, rules, name.as_bytes(), 0, 42), Ok([0, 9]));
    name.push('!');
    assert_eq!(
        s.check_asset(&m, rules, name.as_bytes(), 0, 42),
        Err(NameLength)
    );
    rules.prefix = "xyz";
    // Sign-extended immediates of the two unsigned setb predicates.
    let imm = |va: usize| elf[va - 0x1000] as i8 as u32;
    let mut good = 0;
    let mut mutant = 0;
    for c in 0..128u8 {
        let a = (c as u32).wrapping_add(imm(0x44e59f2)) < imm(0x44e59f5);
        let b = (c as u32).wrapping_add(imm(0x44e59fc)) < imm(0x44e59ff);
        good += usize::from(!(a && b));
        mutant += usize::from((a || b) != (a && b));
        for i in 4..13 {
            let mut name = *b"xyz:123456789";
            name[i] = c;
            assert_eq!(
                s.check_asset(&m, rules, &name, 0, 42),
                if a && b { Err(Character) } else { Ok([0, 9]) }
            );
        }
    }
    assert_eq!(good, 36);
    println!("1152 ASCII placements, {good} accepted code points, OR mutation changes {mutant}");
    s.overrides = Some(Default::default());
    let lookup = |m: &Clearinghouse<AssetMetadata>| s.check_asset(m, rules, b"xyz:AA", 0, 42);
    m.metadata.records = vec![row(b"A"), row(b"AB"), row(b"AA"), row(b"AA")];
    assert_eq!(lookup(&m), Ok([1, 30002]));
    m.metadata.records.truncate(2);
    assert_eq!(lookup(&m), Err(UnknownName(b"AA".to_vec())));
    m.metadata.pdi = Pdi(usize::MAX);
    assert_eq!(lookup(&m), Err(IndexOverflow));
    m.metadata.records.clear();
    assert_eq!(lookup(&m), Err(UnknownName(b"AA".to_vec())));
    m.metadata.pdi = Pdi(usize::MAX / 10000);
    m.metadata.records.resize(usize::MAX % 10000, row(b""));
    m.metadata.records.push(row(b"AA"));
    assert_eq!(lookup(&m), Ok([1, u64::MAX]));
    m.metadata.records.last_mut().unwrap().name.clear();
    assert_eq!(lookup(&m), Err(UnknownName(b"AA".to_vec())));
    m.metadata.records.push(row(b"AA"));
    assert_eq!(lookup(&m), Err(IndexOverflow));
    println!("first hit, miss, empty, MUL/ADD overflow and final representable ID ok");
}
