#![allow(dead_code)]
//! Stand-in l1 crate (MIT, issue 3920): the clearinghouse list of node 115 l1/src/dex_registry
//! and the name to perp-dex-index lookup at 0x446ad60.

pub mod err;
pub use clearinghouses::*;
pub use err::L1Err;

/// The callee get_by_name (0x446af70) and its callers live in one module, so they share a
/// codegen unit. Inherent methods are placed with their self type, so the types live here too.
pub mod clearinghouses {
    use super::*;

    pub struct Hip3SchemaName {
        pub name: String,
    }

    /// HIP-3 data of a clearinghouse; its first Vec capacity carries the Option niche that
    /// the node tests as i64::MIN at clearinghouse offset 0x378.
    #[repr(C)]
    pub struct Hip3 {
        pub assets: Vec<u64>,
        pub pad: [u8; 0x128 - 24],
        pub schema: Box<Hip3SchemaName>,
    }

    #[repr(C)]
    pub struct Clearinghouse {
        pub pad0: [u8; 0x50],
        pub pdi: u64,
        pub pad1: [u8; 0x378 - 0x58],
        pub hip3: Option<Hip3>,
        pub pad3: [u8; 0x510 - 0x4a8],
    }

    pub struct Clearinghouses(pub Vec<Clearinghouse>);

    impl Clearinghouses {
        pub fn get_by_name(&self, name: &str) -> Result<&Clearinghouse, L1Err> {
            if name.is_empty() {
                return Ok(self.0.get(0).ok_or(L1Err::UnknownPdi).unwrap());
            }
            for ch in &self.0 {
                if let Some(h) = &ch.hip3 {
                    if h.schema.name == name {
                        return Ok(ch);
                    }
                }
            }
            Err(L1Err::UnknownPdi)
        }
    }

    /// Small helper; the MIR inliner folds it into its caller before LLVM splits the call site.
    #[cfg(not(helper_q))]
    pub fn pdi_of_name(chs: &Clearinghouses, name: &str) -> Result<u64, L1Err> {
        chs.get_by_name(name).map(|ch| ch.pdi)
    }

    /// Control: the same helper written with ? keeps the found pointer in one merge (383 B).
    #[cfg(helper_q)]
    pub fn pdi_of_name(chs: &Clearinghouses, name: &str) -> Result<u64, L1Err> {
        Ok(chs.get_by_name(name)?.pdi)
    }

    /// 0x446ad60: "spot" names no perp dex; any other name resolves to its dex index.
    #[cfg(not(no_helper))]
    pub fn perp_dex_of_name(chs: &Clearinghouses, name: &str) -> Result<Option<u64>, L1Err> {
        if name == "spot" {
            return Ok(None);
        }
        Ok(Some(pdi_of_name(chs, name)?))
    }

    /// Control: without the helper the error copy collapses (268 B).
    #[cfg(no_helper)]
    pub fn perp_dex_of_name(chs: &Clearinghouses, name: &str) -> Result<Option<u64>, L1Err> {
        if name == "spot" {
            return Ok(None);
        }
        Ok(Some(chs.get_by_name(name)?.pdi))
    }
}

/// A second never-inlined user of the L1Err drop glue keeps that glue out of line.
pub mod company {
    use super::*;
    #[inline(never)]
    pub fn drop_err(e: L1Err) {
        drop(e);
    }
}
