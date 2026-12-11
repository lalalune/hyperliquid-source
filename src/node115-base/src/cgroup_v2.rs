//! CPU quota selection for the contents of a cgroup v2 cpu.max file.

use node115_cpu_quota::{QuotaStage, quota_stage};

/// Apply the quota initializer to a successfully read UTF-8 cpu.max value.
/// It reads the first line, then the first two literal space-separated fields.
/// An unavailable or unlimited quota leaves the cached value alone.
pub fn quota_from_cpu_max(text: &str) -> Option<QuotaStage> {
    let mut fields = text.lines().next()?.split(' ');
    let quota = fields.next()?.parse::<u64>().ok()?;
    let period = fields.next()?.parse::<u64>().ok()?;
    quota_stage(quota, period)
}
