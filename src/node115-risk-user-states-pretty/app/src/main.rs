#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let gx = std::hint::black_box(0usize) as *const book::gpx::GpState;
    if !gx.is_null() {
        println!("{}", book::write_gpx(unsafe { &*gx }));
    }
    let gc = std::hint::black_box(0usize) as *const book::gpx::GpxCompany;
    if !gc.is_null() {
        println!("{}", book::write_gpx_company(unsafe { &*gc }));
    }
    let nz = std::hint::black_box(0usize) as *const book::nz_company::NzCompany;
    if !nz.is_null() {
        println!("{}", book::write_nz_company(unsafe { &*nz }));
    }
    let ec = std::hint::black_box(0usize) as *const book::epochs::EpochCompany;
    if !ec.is_null() {
        println!("{}", book::write_epoch_company(unsafe { &*ec }));
    }
    let et = std::hint::black_box(0usize) as *const book::epochs::EpochTracker;
    if !et.is_null() {
        println!("{}", book::write_epochs(unsafe { &*et }));
    }
    let ro = std::hint::black_box(0usize) as *const book::refo::ReferenceOracle;
    if !ro.is_null() {
        println!("{}", book::write_refo(unsafe { &*ro }));
    }
    let rc = std::hint::black_box(0usize) as *const book::refo::RefoCompany;
    if !rc.is_null() {
        println!("{}", book::write_refo_company(unsafe { &*rc }));
    }
    let sb = std::hint::black_box(0usize) as *const book::obook::SpotBook;
    if !sb.is_null() {
        println!("{}", book::write_spot_book(unsafe { &*sb }));
    }
    let bc = std::hint::black_box(0usize) as *const book::obook::BookCompany;
    if !bc.is_null() {
        println!("{}", book::write_book_company(unsafe { &*bc }));
    }
    let bk = std::hint::black_box(0usize) as *const book::obook::PerpBook;
    if !bk.is_null() {
        println!("{}", book::write_book(unsafe { &*bk }));
    }
    let k1 = std::hint::black_box(0usize) as *const Vec<book::stk::StakeRow>;
    if !k1.is_null() {
        println!("{}", book::write_stake_rows(unsafe { &*k1 }));
    }
    let k2 = std::hint::black_box(0usize) as *const book::stk::StkCompany;
    if !k2.is_null() {
        println!("{}", book::write_stk_company(unsafe { &*k2 }));
    }
    let p1 = std::hint::black_box(0usize) as *const Vec<book::prio::PriorityKey>;
    if !p1.is_null() {
        println!("{}", book::write_prio(unsafe { &*p1 }));
    }
    let p2 = std::hint::black_box(0usize) as *const book::L1Map<u64, book::prio::PriorityKey>;
    if !p2.is_null() {
        println!("{}", book::write_prio_map(unsafe { &*p2 }));
    }
    let p3 = std::hint::black_box(0usize) as *const book::prio::PrioCompanion;
    if !p3.is_null() {
        println!("{}", book::write_prio_company(unsafe { &*p3 }));
    }
    let qh = std::hint::black_box(0usize) as *const book::qids::QHist;
    if !qh.is_null() {
        println!("{}", book::write_qhist(unsafe { &*qh }));
    }
    let mc = std::hint::black_box(0usize) as *const book::meta::MetaCompanion;
    if !mc.is_null() {
        println!("{}", book::write_meta_company(unsafe { &*mc }));
    }
    let rv = std::hint::black_box(0usize) as *const Vec<book::reserve::ReserveAccumulator>;
    if !rv.is_null() {
        println!("{}", book::write_reserve_vec(unsafe { &*rv }));
    }
    let ra = std::hint::black_box(0usize) as *const book::L1Map<u64, book::reserve::ReserveAccumulator>;
    if !ra.is_null() {
        println!("{}", book::write_reserves(unsafe { &*ra }));
    }
    let uc = std::hint::black_box(0usize) as *const book::reserve::UnitsCompanion;
    if !uc.is_null() {
        println!("{}", book::write_units_company(unsafe { &*uc }));
    }
    let dp = std::hint::black_box(0usize) as *const book::L1Map<book::User, book::deployer::DeployerState>;
    if !dp.is_null() {
        println!("{}", book::write_deployers(unsafe { &*dp }));
    }
    let o = std::hint::black_box(0usize) as *const book::L1Map<u64, book::outcome::OutcomeSpec>;
    if !o.is_null() {
        println!("{}", book::write_outcomes(unsafe { &*o }));
    }
    let u = std::hint::black_box(0usize) as *const book::VlmCompanionA;
    if !u.is_null() {
        println!("{}", book::write_vca_compact(unsafe { &*u }));
    }
    let r = std::hint::black_box(0usize) as *const Vec<book::Position>;
    if !r.is_null() {
        println!("{}", book::write_positions(unsafe { &*r }));
    }
    // Never true: the writers are only instantiated here, nothing is executed on purpose.
    let q = std::hint::black_box(0usize) as *const book::ChCompany;
    if !q.is_null() {
        println!("{}", book::write_company(unsafe { &*q }));
    }
    let p = std::hint::black_box(0usize) as *const book::Clearinghouse;
    if !p.is_null() {
        println!("{}", book::write(unsafe { &*p }));
    }
}
