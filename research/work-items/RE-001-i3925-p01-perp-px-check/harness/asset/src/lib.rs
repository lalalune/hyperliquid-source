pub fn wire_asset(asset: usize) -> u32 { if asset < 10_000 || asset > 99_899_999 { if asset < 10_000 { asset as u32 } else { u32::MAX } } else { std::hint::cold_path(); asset as u32 + 100_000 } }
