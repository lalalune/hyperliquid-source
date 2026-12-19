
/// Stand-in for the lock-name formatter 0x1508b00 ("{}:{}" of file and line), reached through a GOT slot.
#[unsafe(no_mangle)]
#[inline(never)]
pub fn node115_site_name(site: node115_base::lock_id::CodeLocation) -> String {
    format!("{}:{}", site.fln, site.line)
}
