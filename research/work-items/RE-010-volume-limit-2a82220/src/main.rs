// Inferred projections for the volume-dependent limit at 0x2a82220.
use std::sync::LazyLock;

#[cfg(test)]
mod tests;
#[cfg(test)]
use tests::{report, special};

type Address = [u8; 20];

#[repr(C)]
pub struct Detail {
    pad: [u8; 0x19],
    mode: u8,
    gap: [u8; 0x17],
    blocked: bool,
}

#[repr(C)]
pub struct Account {
    pad: [u8; 0xa0],
    blocked: bool,
    gap: [u8; 0x17],
    exempt: bool,
    more: [u8; 0xf],
    addr: Address,
}

#[repr(u8)]
pub enum Action<'a> {
    Direct(Address, &'a Detail),
    Indirect(&'a Account),
    Other(Address),
}

#[repr(C)]
#[derive(Default)]
pub struct Record {
    pad: [u64; 4],
    value: u64,
    tail: [u64; 3],
}

#[repr(C)]
pub struct RecordRow {
    hash: u64,
    record: Record,
    key: Address,
}

#[repr(C)]
#[derive(Default, Clone, Copy)]
pub struct Volume {
    scaled: u64,
    raw: u64,
}

#[repr(C)]
#[derive(Default)]
pub struct Local {
    pad: [u64; 10],
    volume: Volume,
    tail: [u64; 3],
}

#[repr(C)]
#[derive(Default)]
pub struct Global {
    pad: [u64; 8],
    volume: Volume,
}

#[repr(C)]
pub struct Row<T> {
    value: T,
    hash: u64,
    key: Address,
}

#[repr(C)]
pub struct Group {
    pad: [u64; 12],
    rows: Vec<Row<Local>>,
    tail: [u8; 0x498],
}

#[repr(C)]
pub struct Exchange {
    pad: [u64; 126],
    rows: Vec<Row<Global>>,
    gap: [u8; 0x3b8],
    groups: Vec<Group>,
    more: [u8; 0x190],
    records: Vec<RecordRow>,
}

// The caller at 0x23e8b0b tests the high tag and moves 32 bytes on
// the other path. Only the first word is set by this function.
#[derive(Debug, PartialEq)]
#[repr(u64)]
pub enum Response {
    Allow = 0x8000_0000_0000_001b,
    Limit = 0x8000_0000_0000_0018,
    Opaque([u64; 3]) = 0,
}

// Stand-ins for the three outlined lookups. Linear searches suffice
// for the test rows. The original routines also handle indexed maps.
mod external {
    use super::*;

    #[no_mangle]
    #[inline(never)]
    pub fn lookup<'a>(ex: &'a Exchange, key: &Address) -> &'a Record {
        #[cfg(test)]
        tests::observe(tests::Event::Lookup(*key));
        static EMPTY: LazyLock<Record> = LazyLock::new(Record::default);
        ex.records
            .iter()
            .find(|r| r.key == *key)
            .map(|r| &r.record)
            .unwrap_or(&EMPTY)
    }

    #[no_mangle]
    #[inline(never)]
    pub fn group_row<'a>(rows: &'a Vec<Row<Local>>, key: &Address) -> Option<&'a Local> {
        #[cfg(test)]
        tests::observe(tests::Event::GroupProbe(*key));
        rows.iter().find(|r| r.key == *key).map(|r| &r.value)
    }

    #[no_mangle]
    #[inline(never)]
    pub fn global_row<'a>(rows: &'a Vec<Row<Global>>, key: &Address) -> Option<&'a Global> {
        #[cfg(test)]
        tests::observe(tests::Event::GlobalProbe(*key));
        rows.iter().find(|r| r.key == *key).map(|r| &r.value)
    }
}

// Source locations recovered from the node's overflow-report arguments.
#[derive(Debug, PartialEq, Clone, Copy)]
#[repr(C)]
pub struct Site {
    file: &'static str,
    line: u32,
    column: u32,
}

const GROUP_SITE: Site = Site {
    file: "l1/src/qtys/impl_ntl.rs",
    line: 682,
    column: 1,
};
const SCALED_SITE: Site = Site {
    file: "l1/src/scaled_vlm.rs",
    line: 16,
    column: 21,
};
const RAW_SITE: Site = Site {
    file: "l1/src/raw_vlm.rs",
    line: 17,
    column: 21,
};

#[cfg(not(test))]
extern "Rust" {
    fn special(key: &Address) -> bool;
    fn report(code: u8, site: &Site);
}

#[inline(always)]
fn plus(x: u64, y: u64, site: &Site) -> u64 {
    x.checked_add(y).unwrap_or_else(|| {
        // SAFETY: the reporter borrows the location only for this call.
        unsafe { report(0, site) };
        x.saturating_add(y)
    })
}

mod target {
    use super::*;

    static LOCAL: LazyLock<Local> = LazyLock::new(Local::default);
    static GLOBAL: LazyLock<Global> = LazyLock::new(Global::default);

    #[inline(always)]
    fn total(ex: &Exchange, key: &Address) -> u64 {
        let mut global_key = [0; 20];
        global_key.copy_from_slice(key);
        let mut scaled = 0;
        let mut raw = 0;
        for g in &ex.groups {
            // Each probe has a fresh address copy. Both defaults are
            // evaluated eagerly, even when the respective lookup hits.
            let v = external::group_row(&g.rows, &{ *key })
                .unwrap_or(&LOCAL)
                .volume;
            scaled = plus(scaled, v.scaled, &GROUP_SITE);
            raw = plus(raw, v.raw, &GROUP_SITE);
        }
        let v = external::global_row(&ex.rows, &global_key)
            .unwrap_or(&GLOBAL)
            .volume;
        scaled = plus(scaled, v.scaled, &SCALED_SITE);
        // The last raw sum matters only for its overflow report.
        let _ = plus(raw, v.raw, &RAW_SITE);
        scaled
    }

    #[no_mangle]
    pub fn target_fn(ex: &Exchange, action: &Action) -> Response {
        use Action::*;
        let input = match action {
            Direct(a, _) => a,
            Indirect(a) => &a.addr,
            Other(a) => a,
        };
        // Keep the tail-first copy and the shared lookup across variants.
        let mut key = [0; 20];
        key[16..].copy_from_slice(&input[16..]);
        key[..16].copy_from_slice(&input[..16]);
        let value = external::lookup(ex, &key).value;
        if value < 1000 {
            return Response::Allow;
        }
        if matches!(action, Indirect(a) if a.exempt) || key.cmp(&[255; 20]).is_eq() {
            return Response::Allow;
        }
        if match action {
            Direct(_, d) => d.blocked || d.mode != 2,
            Indirect(a) => a.blocked,
            Other(_) => true,
        } {
            return Response::Limit;
        }
        // SAFETY: key points to all 20 initialized bytes for this call.
        let limit = if unsafe { special(&key) } {
            10_000
        } else {
            1000 + (total(ex, &key) / 500_000_000).min(4000)
        };
        if value < limit {
            Response::Allow
        } else {
            Response::Limit
        }
    }
}

fn main() {}
