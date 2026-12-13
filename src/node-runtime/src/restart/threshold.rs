/// Resolve the paging threshold read by the two #115 restart loops
/// at 0x2af011a and 0x2cbb6b4. Configuration roots are cached, the
/// numeric setting is read for each decision.
pub fn restart_threshold() -> u64 {
    use global_constants::STATIC_CONFIG;
    node115_base::restart::restart_threshold(&STATIC_CONFIG.cham_dir, || &STATIC_CONFIG.home_dir)
}
