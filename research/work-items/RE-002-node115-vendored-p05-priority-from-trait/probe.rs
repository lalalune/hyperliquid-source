
// Appended to a copy of RE-012-node115-priority-json-5260b00/priority.rs by build.sh: a plain caller of
// serde_json::from_str::<NodeGossipPriorityConfig>. The MIR inliner inlines from_str into it and from_trait
// stays a function of its own, as at 0x5257cb0 in node #115.
#[no_mangle]
#[inline(never)]
pub fn prio_from_str(s: &str) -> serde_json::Result<at_5260b00::NodeGossipPriorityConfig> { serde_json::from_str(s) }
