use std::alloc::{GlobalAlloc, Layout};
use std::sync::LazyLock;

unsafe extern "C" {
    fn sdallocx(ptr: *mut u8, size: usize, flags: i32);
    fn malloc(size: usize) -> *mut u8;
}

struct JemallocDealloc;

unsafe impl GlobalAlloc for JemallocDealloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        unsafe { malloc(layout.size()) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { sdallocx(ptr, layout.size(), 0) }
    }
}

#[global_allocator]
static ALLOC: JemallocDealloc = JemallocDealloc;

#[repr(C)]
pub struct SolvencyArgs<'a> {
    pub vip_adds: &'a Vec<f64>,
    pub mm_adds: &'a Vec<f64>,
    pub vip_crosses: &'a Vec<f64>,
    pub base_add: f64,
    pub base_cross: f64,
    pub max_staking_discount: f64,
    pub referral_discount: f64,
    pub trial_discount: f64,
    pub referrer_keep: f64,
}

static SOLVENCY_ALERT_STATE: LazyLock<[u64; 3]> =
    LazyLock::new(|| std::hint::black_box([0u64; 3]));

const FEE_SCALES: [f64; 6] = [1.0, 0.2, 6.0, 0.1, 2.0, 40.0];

pub struct SecondPassEnv<'a> {
    pub scales: [f64; 6],
    pub min_cross: &'a f64,
    pub max_staking_discount: &'a f64,
    pub trial_discount: &'a f64,
    pub inputs: &'a SolvencyArgs<'a>,
    pub min_add: &'a f64,
    pub max_cross: &'a f64,
}

pub enum SecondPassErr {
    VariantA(String),
    VariantB(String),
}

#[inline(never)]
fn check_second_pass(env: SecondPassEnv<'_>) -> Result<(), SecondPassErr> {
    std::hint::black_box(&env);
    Ok(())
}

#[unsafe(no_mangle)]
pub extern "Rust" fn net_fee_solvency_36a58d0(inputs: &SolvencyArgs<'_>) -> bool {
    let &SolvencyArgs {
        vip_adds,
        mm_adds,
        vip_crosses,
        base_add,
        base_cross,
        max_staking_discount,
        referral_discount,
        trial_discount,
        referrer_keep,
    } = inputs;

    let min_vip_add = vip_adds.last().copied().unwrap_or(base_add);
    let min_mm_add = mm_adds.last().copied().unwrap_or(base_add);
    let min_add = min_vip_add.min(min_mm_add);
    let min_cross = vip_crosses.last().copied().unwrap_or(base_cross);
    let max_cross = vip_crosses.first().copied().unwrap_or(base_cross);

    let after_stake = (1.0 - max_staking_discount) * min_cross;
    let net_ref = ((1.0 - referral_discount) * after_stake) * (1.0 - referrer_keep);
    let net_trial = (1.0 - trial_discount) * after_stake;

    let mut ok = true;
    for net in [net_ref, net_trial] {
        for s in FEE_SCALES {
            if net.mul_add(s, min_add * s) < 5e-6 {
                ok = false;
                break;
            }
        }
        if !ok {
            break;
        }
    }

    let res = if ok {
        check_second_pass(SecondPassEnv {
            scales: FEE_SCALES,
            min_cross: &min_cross,
            max_staking_discount: &max_staking_discount,
            trial_discount: &trial_discount,
            inputs,
            min_add: &min_add,
            max_cross: &max_cross,
        })
    } else {
        let _ = &*SOLVENCY_ALERT_STATE;
        return false;
    };

    if let Err(e) = res {
        match e {
            SecondPassErr::VariantA(s) => drop(s),
            SecondPassErr::VariantB(s) => drop(s),
        }
        return false;
    }
    true
}
