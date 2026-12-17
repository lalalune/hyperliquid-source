#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[inline(never)]
pub fn change_spec(provider: &mut PrecompileProvider, spec: SpecId) -> bool {
    if spec as u8 == provider.spec as u8 {
        return false;
    }
    let inner = StdPrecompiles::new(SPEC_TO_PRECOMPILE[spec as usize]);
    provider.inner = inner;
    provider.spec = spec;
    provider.addresses = build_addresses(inner);
    true
}

#[inline(always)]
fn build_addresses(inner: &StdPrecompiles) -> AddrSet {
    let mut next = inner.addresses.clone_inner();
    next.0.extend(READ_PRECOMPILE_ENTRIES.iter().map(|e| e.addr));
    next
}

#[test]
fn unchanged_spec_preserves_custom_set_and_changed_spec_replaces_it() {
    let extra = [37; 11];
    let mut provider = evm_read_precompile_provider_ctor(SpecId::Frontier, &extra);
    let custom = [0xff; 20];
    provider.addresses.0.insert(custom);
    let first = provider.inner;
    assert!(!change_spec(&mut provider, SpecId::Frontier));
    assert!(provider.addresses.0.contains(&custom));

    // Distinct spec bytes can share one standard precompile slot.
    assert!(change_spec(&mut provider, SpecId::Homestead));
    assert!(std::ptr::eq(provider.inner, first));
    assert!(!provider.addresses.0.contains(&custom));
    assert!(change_spec(&mut provider, SpecId::Shanghai));
    assert!(!std::ptr::eq(provider.inner, first));
    assert_eq!(provider.spec as u8, 14);
    assert_eq!(provider.extra_ctx, extra);
    for entry in &READ_PRECOMPILE_ENTRIES {
        assert!(provider.addresses.0.contains(&entry.addr));
    }
}
