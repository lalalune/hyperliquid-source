#![forbid(unsafe_code)]

#[derive(Debug)]
pub struct UnwindDrop;

impl Drop for UnwindDrop {
    #[inline(never)]
    fn drop(&mut self) {
        if std::hint::black_box(false) {
            panic!("unwind guard");
        }
    }
}

#[derive(Debug)]
#[repr(u16)]
pub enum ErrKind {
    V0 = 0,
    E138 = 0x138,
    E156 = 0x156,
    D1(UnwindDrop) = 0x19d,
    S1(String) = 0x19e,
    S2(Vec<String>) = 0x19f,
    Big([u128; 6]) = 0x1a1,
}

#[repr(C)]
pub struct UserState {
    pub pad: [u8; 0x78],
}

#[repr(C)]
pub struct Ch {
    pub pad0: [u8; 0x50],
    pub pdi: usize,
    pub pad1: [u8; 0x8],
    pub map_60: [u8; 0xe8],
    pub field_148: [u8; 0x3c8],
}

#[repr(C)]
pub struct Clearinghouses(pub Vec<Ch>);

impl Clearinghouses {
    #[inline(always)]
    pub fn get(&self, pdi: usize) -> &Ch {
        self.0.get(pdi).ok_or(ErrKind::E156).unwrap()
    }

    #[inline(always)]
    pub fn get_mut(&mut self, pdi: usize) -> &mut Ch {
        (pdi < self.0.len())
            .then_some(())
            .ok_or(ErrKind::E156)
            .unwrap();
        &mut self.0[pdi]
    }
}

#[repr(C)]
pub struct St {
    pub pad0: [u8; 0x7c0],
    pub chs: Clearinghouses,
    pub fee_tracker: [u8; 0x32e8],
}

#[repr(C)]
pub struct St2 {
    pub pad0: [u8; 0x1330],
    pub chs: Clearinghouses,
    pub fee_tracker: [u8; 0x32e8],
}

#[repr(C)]
pub struct Summary {
    pub val: i64,
    pub rest: [u64; 13],
}

pub enum OptArg {
    Val(u64),
    Unit,
}

#[inline(never)]
pub fn apply_item(_ch: &mut Ch, _asset: usize, _val: u32) -> Result<(), ErrKind> {
    if std::hint::black_box(false) {
        Err(ErrKind::V0)
    } else {
        Ok(())
    }
}

#[inline(never)]
pub fn compute_summary(
    _u: &UserState,
    _a: usize,
    _b: OptArg,
    _f148: &[u8; 0x3c8],
    _ch: &Ch,
) -> Summary {
    std::hint::black_box(Summary {
        val: 0,
        rest: [0; 13],
    })
}

#[inline(never)]
pub fn fee_action(
    _ft: &mut [u8; 0x32e8],
    _a2: usize,
    _user: &[u8; 20],
    _opt: Option<&u8>,
) -> Result<(), ErrKind> {
    if std::hint::black_box(false) {
        Err(ErrKind::V0)
    } else {
        Ok(())
    }
}
