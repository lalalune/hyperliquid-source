//! A second downstream crate: its own copy of load_account_optional with runtime flags.
use revm_context::primitives::Address;

/// Runtime load_code and skip_cold_load, so the flags stay arguments.
#[inline(never)]
pub fn lo3<'a>(j: &'a mut revm_context::JournalInner<revm_context::JournalEntry>, db: &'a mut &'a mut up::Db, a: Address, code: bool, skip: bool) -> bool {
    match j.load_account_optional(db, a, code, skip) { Ok(r) => r.is_cold ^ (r.data.info.nonce == 3), Err(_) => false }
}

/// Constant flags, a second call site.
#[inline(never)]
pub fn lo4<'a>(j: &'a mut revm_context::JournalInner<revm_context::JournalEntry>, db: &'a mut &'a mut up::Db, a: Address) -> bool {
    match j.load_account_optional(db, a, true, false) { Ok(r) => r.is_cold ^ (r.data.info.nonce == 4), Err(_) => false }
}

/// Bulk for the root module.
pub mod r {
    /// Unrelated bulk so this module stays its own codegen unit (rustc merges small units).
    #[inline(never)]
    pub fn bulk3(v: &mut std::collections::BTreeMap<u64, Vec<String>>, k: u64, t: &str) -> usize {
        let e = v.entry(k ^ 3).or_default();
        e.push(format!("{t}-{k}-3"));
        e.sort();
        e.dedup();
        let mut h = std::collections::HashMap::<String, u64>::new();
        for (i, (a, b)) in v.iter().enumerate() { for x in b { *h.entry(x.clone()).or_default() += a + i as u64; } }
        let mut w: Vec<_> = h.into_iter().collect();
        w.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        v.retain(|a, b| (a + b.len() as u64) % 7 != 3);
        w.iter().map(|(a, b)| a.len() + *b as usize).sum()
    }

    /// Unrelated bulk so this module stays its own codegen unit (rustc merges small units).
    #[inline(never)]
    pub fn bulk4(v: &mut std::collections::BTreeMap<u64, Vec<String>>, k: u64, t: &str) -> usize {
        let e = v.entry(k ^ 4).or_default();
        e.push(format!("{t}-{k}-4"));
        e.sort();
        e.dedup();
        let mut h = std::collections::HashMap::<String, u64>::new();
        for (i, (a, b)) in v.iter().enumerate() { for x in b { *h.entry(x.clone()).or_default() += a + i as u64; } }
        let mut w: Vec<_> = h.into_iter().collect();
        w.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        v.retain(|a, b| (a + b.len() as u64) % 7 != 4);
        w.iter().map(|(a, b)| a.len() + *b as usize).sum()
    }
}

/// A second module (own codegen unit) that reaches Bytecode::default_ref.
pub mod b {
    /// Clones the shared default bytecode.
    #[inline(never)]
    pub fn bd() -> revm_context::state::Bytecode { Default::default() }

    /// Unrelated bulk so this module stays its own codegen unit (rustc merges small units).
    #[inline(never)]
    pub fn bulk1(v: &mut std::collections::BTreeMap<u64, Vec<String>>, k: u64, t: &str) -> usize {
        let e = v.entry(k ^ 1).or_default();
        e.push(format!("{t}-{k}-1"));
        e.sort();
        e.dedup();
        let mut h = std::collections::HashMap::<String, u64>::new();
        for (i, (a, b)) in v.iter().enumerate() { for x in b { *h.entry(x.clone()).or_default() += a + i as u64; } }
        let mut w: Vec<_> = h.into_iter().collect();
        w.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        v.retain(|a, b| (a + b.len() as u64) % 7 != 1);
        w.iter().map(|(a, b)| a.len() + *b as usize).sum()
    }

    /// Unrelated bulk so this module stays its own codegen unit (rustc merges small units).
    #[inline(never)]
    pub fn bulk2(v: &mut std::collections::BTreeMap<u64, Vec<String>>, k: u64, t: &str) -> usize {
        let e = v.entry(k ^ 2).or_default();
        e.push(format!("{t}-{k}-2"));
        e.sort();
        e.dedup();
        let mut h = std::collections::HashMap::<String, u64>::new();
        for (i, (a, b)) in v.iter().enumerate() { for x in b { *h.entry(x.clone()).or_default() += a + i as u64; } }
        let mut w: Vec<_> = h.into_iter().collect();
        w.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        v.retain(|a, b| (a + b.len() as u64) % 7 != 2);
        w.iter().map(|(a, b)| a.len() + *b as usize).sum()
    }
}
