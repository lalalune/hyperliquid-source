use crate::m::Map;

#[inline(never)]
pub fn expand(s: &str, vars: &Map) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some((before, after)) = rest.split_once('{') {
        out.push_str(before);
        match after.split_once('}') {
            Some((key, tail)) => match vars.get(key) {
                Some(v) => { out.push_str(v); rest = tail; }
                None => { out.push('{'); rest = after; }
            },
            None => { out.push('{'); out.push_str(after); return out; }
        }
    }
    out.push_str(rest);
    out
}

#[repr(u16)]
pub enum RiskError {
    V0 = 0,
    Msg(&'static str) = 0x191,
    Last = 0x1a1,
}

pub enum NameKind<'a> {
    Outcome(&'a [String; 2]),
    Question,
    Other,
}

#[inline(never)]
pub fn validate_names(kind: NameKind, name: &str, vars: &Map) -> Result<(), RiskError> {
    let max = match kind {
        NameKind::Outcome(_) => 70,
        NameKind::Question => 70,
        NameKind::Other => 25,
    };
    let name = expand(name, vars);
    if name.len() > max {
        return Err(RiskError::Msg("name too long"));
    }
    if let NameKind::Outcome(sides) = kind {
        for side in sides {
            let side = expand(side, vars);
            if side.len() > 10 {
                return Err(RiskError::Msg("side name too long"));
            }
        }
    }
    Ok(())
}

#[inline(never)]
pub fn keep_find(s: &str) -> Option<usize> { s.find(':') }
#[inline(never)]
pub fn keep_split(s: &str) -> Option<&str> { s.split(':').next() }


#[inline(never)]
pub fn fill_outcome(k: u32, a: &str, b: u64) -> String {
    let mut v = String::new();
    match k {
        0 => v.push_str(&format!("{} 0 {}", a, b * 3)),
        1 => v.push_str(&format!("{} 1 {}", a, b * 4)),
        2 => v.push_str(&format!("{} 2 {}", a, b * 5)),
        3 => v.push_str(&format!("{} 3 {}", a, b * 6)),
        4 => v.push_str(&format!("{} 4 {}", a, b * 7)),
        5 => v.push_str(&format!("{} 5 {}", a, b * 8)),
        6 => v.push_str(&format!("{} 6 {}", a, b * 9)),
        7 => v.push_str(&format!("{} 7 {}", a, b * 10)),
        8 => v.push_str(&format!("{} 8 {}", a, b * 11)),
        9 => v.push_str(&format!("{} 9 {}", a, b * 12)),
        10 => v.push_str(&format!("{} 10 {}", a, b * 13)),
        11 => v.push_str(&format!("{} 11 {}", a, b * 14)),
        12 => v.push_str(&format!("{} 12 {}", a, b * 15)),
        13 => v.push_str(&format!("{} 13 {}", a, b * 16)),
        14 => v.push_str(&format!("{} 14 {}", a, b * 17)),
        15 => v.push_str(&format!("{} 15 {}", a, b * 18)),
        16 => v.push_str(&format!("{} 16 {}", a, b * 19)),
        17 => v.push_str(&format!("{} 17 {}", a, b * 20)),
        18 => v.push_str(&format!("{} 18 {}", a, b * 21)),
        19 => v.push_str(&format!("{} 19 {}", a, b * 22)),
        20 => v.push_str(&format!("{} 20 {}", a, b * 23)),
        21 => v.push_str(&format!("{} 21 {}", a, b * 24)),
        22 => v.push_str(&format!("{} 22 {}", a, b * 25)),
        23 => v.push_str(&format!("{} 23 {}", a, b * 26)),
        24 => v.push_str(&format!("{} 24 {}", a, b * 27)),
        25 => v.push_str(&format!("{} 25 {}", a, b * 28)),
        26 => v.push_str(&format!("{} 26 {}", a, b * 29)),
        27 => v.push_str(&format!("{} 27 {}", a, b * 30)),
        28 => v.push_str(&format!("{} 28 {}", a, b * 31)),
        29 => v.push_str(&format!("{} 29 {}", a, b * 32)),
        30 => v.push_str(&format!("{} 30 {}", a, b * 33)),
        31 => v.push_str(&format!("{} 31 {}", a, b * 34)),
        32 => v.push_str(&format!("{} 32 {}", a, b * 35)),
        33 => v.push_str(&format!("{} 33 {}", a, b * 36)),
        34 => v.push_str(&format!("{} 34 {}", a, b * 37)),
        35 => v.push_str(&format!("{} 35 {}", a, b * 38)),
        36 => v.push_str(&format!("{} 36 {}", a, b * 39)),
        37 => v.push_str(&format!("{} 37 {}", a, b * 40)),
        38 => v.push_str(&format!("{} 38 {}", a, b * 41)),
        39 => v.push_str(&format!("{} 39 {}", a, b * 42)),
        40 => v.push_str(&format!("{} 40 {}", a, b * 43)),
        41 => v.push_str(&format!("{} 41 {}", a, b * 44)),
        42 => v.push_str(&format!("{} 42 {}", a, b * 45)),
        43 => v.push_str(&format!("{} 43 {}", a, b * 46)),
        44 => v.push_str(&format!("{} 44 {}", a, b * 47)),
        45 => v.push_str(&format!("{} 45 {}", a, b * 48)),
        46 => v.push_str(&format!("{} 46 {}", a, b * 49)),
        47 => v.push_str(&format!("{} 47 {}", a, b * 50)),
        48 => v.push_str(&format!("{} 48 {}", a, b * 51)),
        49 => v.push_str(&format!("{} 49 {}", a, b * 52)),
        50 => v.push_str(&format!("{} 50 {}", a, b * 53)),
        51 => v.push_str(&format!("{} 51 {}", a, b * 54)),
        52 => v.push_str(&format!("{} 52 {}", a, b * 55)),
        53 => v.push_str(&format!("{} 53 {}", a, b * 56)),
        54 => v.push_str(&format!("{} 54 {}", a, b * 57)),
        55 => v.push_str(&format!("{} 55 {}", a, b * 58)),
        56 => v.push_str(&format!("{} 56 {}", a, b * 59)),
        57 => v.push_str(&format!("{} 57 {}", a, b * 60)),
        58 => v.push_str(&format!("{} 58 {}", a, b * 61)),
        59 => v.push_str(&format!("{} 59 {}", a, b * 62)),
        60 => v.push_str(&format!("{} 60 {}", a, b * 63)),
        61 => v.push_str(&format!("{} 61 {}", a, b * 64)),
        62 => v.push_str(&format!("{} 62 {}", a, b * 65)),
        63 => v.push_str(&format!("{} 63 {}", a, b * 66)),
        64 => v.push_str(&format!("{} 64 {}", a, b * 67)),
        65 => v.push_str(&format!("{} 65 {}", a, b * 68)),
        66 => v.push_str(&format!("{} 66 {}", a, b * 69)),
        67 => v.push_str(&format!("{} 67 {}", a, b * 70)),
        68 => v.push_str(&format!("{} 68 {}", a, b * 71)),
        69 => v.push_str(&format!("{} 69 {}", a, b * 72)),
        70 => v.push_str(&format!("{} 70 {}", a, b * 73)),
        71 => v.push_str(&format!("{} 71 {}", a, b * 74)),
        72 => v.push_str(&format!("{} 72 {}", a, b * 75)),
        73 => v.push_str(&format!("{} 73 {}", a, b * 76)),
        74 => v.push_str(&format!("{} 74 {}", a, b * 77)),
        75 => v.push_str(&format!("{} 75 {}", a, b * 78)),
        76 => v.push_str(&format!("{} 76 {}", a, b * 79)),
        77 => v.push_str(&format!("{} 77 {}", a, b * 80)),
        78 => v.push_str(&format!("{} 78 {}", a, b * 81)),
        79 => v.push_str(&format!("{} 79 {}", a, b * 82)),
        80 => v.push_str(&format!("{} 80 {}", a, b * 83)),
        81 => v.push_str(&format!("{} 81 {}", a, b * 84)),
        82 => v.push_str(&format!("{} 82 {}", a, b * 85)),
        83 => v.push_str(&format!("{} 83 {}", a, b * 86)),
        84 => v.push_str(&format!("{} 84 {}", a, b * 87)),
        85 => v.push_str(&format!("{} 85 {}", a, b * 88)),
        86 => v.push_str(&format!("{} 86 {}", a, b * 89)),
        87 => v.push_str(&format!("{} 87 {}", a, b * 90)),
        88 => v.push_str(&format!("{} 88 {}", a, b * 91)),
        89 => v.push_str(&format!("{} 89 {}", a, b * 92)),
        90 => v.push_str(&format!("{} 90 {}", a, b * 93)),
        91 => v.push_str(&format!("{} 91 {}", a, b * 94)),
        92 => v.push_str(&format!("{} 92 {}", a, b * 95)),
        93 => v.push_str(&format!("{} 93 {}", a, b * 96)),
        94 => v.push_str(&format!("{} 94 {}", a, b * 97)),
        95 => v.push_str(&format!("{} 95 {}", a, b * 98)),
        96 => v.push_str(&format!("{} 96 {}", a, b * 99)),
        97 => v.push_str(&format!("{} 97 {}", a, b * 100)),
        98 => v.push_str(&format!("{} 98 {}", a, b * 101)),
        99 => v.push_str(&format!("{} 99 {}", a, b * 102)),
        100 => v.push_str(&format!("{} 100 {}", a, b * 103)),
        101 => v.push_str(&format!("{} 101 {}", a, b * 104)),
        102 => v.push_str(&format!("{} 102 {}", a, b * 105)),
        103 => v.push_str(&format!("{} 103 {}", a, b * 106)),
        104 => v.push_str(&format!("{} 104 {}", a, b * 107)),
        105 => v.push_str(&format!("{} 105 {}", a, b * 108)),
        106 => v.push_str(&format!("{} 106 {}", a, b * 109)),
        107 => v.push_str(&format!("{} 107 {}", a, b * 110)),
        108 => v.push_str(&format!("{} 108 {}", a, b * 111)),
        109 => v.push_str(&format!("{} 109 {}", a, b * 112)),
        110 => v.push_str(&format!("{} 110 {}", a, b * 113)),
        111 => v.push_str(&format!("{} 111 {}", a, b * 114)),
        112 => v.push_str(&format!("{} 112 {}", a, b * 115)),
        113 => v.push_str(&format!("{} 113 {}", a, b * 116)),
        114 => v.push_str(&format!("{} 114 {}", a, b * 117)),
        115 => v.push_str(&format!("{} 115 {}", a, b * 118)),
        116 => v.push_str(&format!("{} 116 {}", a, b * 119)),
        117 => v.push_str(&format!("{} 117 {}", a, b * 120)),
        118 => v.push_str(&format!("{} 118 {}", a, b * 121)),
        119 => v.push_str(&format!("{} 119 {}", a, b * 122)),
        _ => {}
    }
    v
}

#[inline(never)]
pub fn keep_words(n: u64) -> Vec<u64> {
    let mut v: Vec<u64> = Vec::new();
    v.reserve(n as usize);
    v.extend_from_slice(&[n, n + 1]);
    v
}

#[inline(never)]
pub fn check_names(which: u8, sides: &[String; 2], name: &str, vars: &Map) -> bool {
    let k = match which {
        0 => NameKind::Outcome(sides),
        1 => NameKind::Question,
        _ => NameKind::Other,
    };
    validate_names(k, name, vars).is_ok()
}
