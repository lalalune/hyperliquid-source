//! Node #115 boundary and adversarial tests for `node115-indexed-artifact-variant`
//! (`0x1500470` / `0x57c41a0`, SHA-256
//! `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

use node115_indexed_artifact_variant::IndexedArtifactVariant;

#[test]
fn round_trips_all_five_variants_and_indices_contiguously() {
    assert_eq!(IndexedArtifactVariant::ALL.len(), 5);
    for (expected_idx, &variant) in IndexedArtifactVariant::ALL.iter().enumerate() {
        assert_eq!(variant.index(), expected_idx as u8);
        assert_eq!(IndexedArtifactVariant::from_name(variant.name()), Some(variant));
    }
}

#[test]
fn rejects_case_whitespace_prefix_suffix_and_empty_variants() {
    let invalid = [
        "",
        " ",
        "nodemetadata",
        "NODEMETADATA",
        "NodeMetadata ",
        " NodeMetadata",
        "NodeMetadata\0",
        "NodeMetadata\n",
        "NodeMetadat",
        "NodeMetadata2",
        "PublisherBinaryMetadat",
        "PublisherBinaryMetadataExtra",
        "VisorArtifact",
        "HotfixArtifact",
        "Unknown",
    ];
    for name in invalid {
        assert_eq!(
            IndexedArtifactVariant::from_name(name),
            None,
            "unexpected match for {name:?}"
        );
    }
}
