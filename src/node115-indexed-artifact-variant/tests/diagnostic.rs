use node115_indexed_artifact_variant::IndexedArtifactVariant;

#[test]
fn rejection_preserves_the_entire_spelling() {
    for name in ["", "NodeMetadata\0", "é`\n", "PublisherBinaryMetadatA"] {
        let err = IndexedArtifactVariant::try_from(name).unwrap_err();
        assert_eq!(
            err.to_string(),
            format!("unknown variant `{name}`, expected one of `NodeMetadata`, `VisorMetadata`, `HotfixMetadata`, `NodeArtifact`, `PublisherBinaryMetadata`")
        );
    }
    for variant in IndexedArtifactVariant::ALL {
        assert_eq!(
            IndexedArtifactVariant::try_from(variant.name()),
            Ok(variant)
        );
    }
}
