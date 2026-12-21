use chronofact::{ClaimCategory, ClaimExtractor, FactVerifier, SourceChunk, VerificationStatus};

#[test]
fn test_claim_extractor_filters_filler() {
    let extractor = ClaimExtractor::new();
    let text = "Hello there! I can help you with that. Next.js 16 deprecated server actions with the old syntax. The function configureRoutes now takes an options object.";
    
    let claims = extractor.extract_claims(text);
    // Should filter "Hello there!" and "I can help you with that"
    assert_eq!(claims.len(), 2);
    assert_eq!(claims[0].category, ClaimCategory::VersionCompatibility);
    assert_eq!(claims[1].category, ClaimCategory::TechnicalApi);
}

#[test]
fn test_fact_verifier_entailment_and_contradiction() {
    let extractor = ClaimExtractor::new();
    let verifier = FactVerifier::new();

    let sources = vec![
        SourceChunk {
            id: "SRC-1".to_string(),
            title: "Next.js 16 Migration Guide".to_string(),
            url: "https://nextjs.org/docs".to_string(),
            content: "In version 16, server actions with the old syntax are deprecated. You must use the new actions module.".to_string(),
            integrity_hash: "hash123".to_string(),
            is_sanitized: true,
        },
        SourceChunk {
            id: "SRC-2".to_string(),
            title: "Legacy API Docs".to_string(),
            url: "https://nextjs.org/legacy".to_string(),
            content: "The old syntax is not supported in Next.js 16 and has been removed.".to_string(),
            integrity_hash: "hash456".to_string(),
            is_sanitized: true,
        },
    ];

    // True statement matching evidence
    let true_text = "Next.js 16 deprecated server actions with the old syntax.";
    let claims = extractor.extract_claims(true_text);
    let report = verifier.verify_claims(&claims, &sources);

    assert_eq!(report.entailed_count, 1);
    assert_eq!(report.contradicted_count, 0);
    assert_eq!(report.claims[0].status, VerificationStatus::Entailed);
    assert!(report.claims[0].matched_source_ids.contains(&"SRC-1".to_string()));

    // Contradictory statement asserting support when sources state removal/unsupported
    let false_text = "Next.js 16 supports the old syntax seamlessly with full backwards compatibility.";
    let false_claims = extractor.extract_claims(false_text);
    let false_report = verifier.verify_claims(&false_claims, &sources);

    assert_eq!(false_report.contradicted_count, 1);
    assert_eq!(false_report.claims[0].status, VerificationStatus::Contradicted);
    assert!(false_report.hallucination_risk_index.expect("checked claims must yield a risk index") > 0.5);
}

#[test]
fn test_astra_openai_vs_google_contradiction() {
    let extractor = ClaimExtractor::new();
    let verifier = FactVerifier::new();

    // 1. False claim: Astra 6 is from Google DeepMind
    let false_text = "Google DeepMind released Astra 6 as their new frontier flagship model.";
    let claims = extractor.extract_claims(false_text);
    let report = verifier.verify_claims(&claims, &[]);

    assert_eq!(report.contradicted_count, 1);
    assert_eq!(report.claims[0].status, VerificationStatus::Contradicted);
    assert!(report.claims[0].rationale.contains("OpenAI, NOT Google"));

    // 2. True claim: Astra 6 is from OpenAI
    let true_text = "OpenAI released GPT-6 Astra and Sol 6.1 in September 2026.";
    let true_claims = extractor.extract_claims(true_text);
    let true_report = verifier.verify_claims(&true_claims, &[]);

    assert_eq!(true_report.entailed_count, 1);
    assert_eq!(true_report.claims[0].status, VerificationStatus::Entailed);
    assert_eq!(true_report.contradicted_count, 0);
}

#[test]
fn test_polarity_antonym_contradiction() {
    let extractor = ClaimExtractor::new();
    let verifier = FactVerifier::new();

    let sources = vec![
        SourceChunk {
            id: "SEC-1".to_string(),
            title: "Security Config".to_string(),
            url: "https://example.com/sec".to_string(),
            content: "Remote root authentication is disabled by default in production deployments.".to_string(),
            integrity_hash: "hash_sec".to_string(),
            is_sanitized: true,
        },
    ];

    // Contradictory assertion using direct antonym
    let claim_text = "Remote root authentication is enabled by default in production deployments.";
    let claims = extractor.extract_claims(claim_text);
    let report = verifier.verify_claims(&claims, &sources);

    assert_eq!(report.contradicted_count, 1, "Antonym pair (enabled vs disabled) must trigger contradiction");
    assert_eq!(report.claims[0].status, VerificationStatus::Contradicted);
    assert!(report.claims[0].rationale.contains("Polarity inversion antonym detected"));
}

#[test]
fn test_concessive_clause_ambiguity_triage() {
    let extractor = ClaimExtractor::new();
    let verifier = FactVerifier::new();

    let sources = vec![
        SourceChunk {
            id: "REL-2".to_string(),
            title: "Release Notes".to_string(),
            url: "https://example.com/rel".to_string(),
            content: "Although v2.0 deprecated OpenSSL, v2.1 temporarily restored it behind a feature flag.".to_string(),
            integrity_hash: "hash_rel".to_string(),
            is_sanitized: true,
        },
    ];

    let claim_text = "OpenSSL is fully supported and enabled without restrictions.";
    let claims = extractor.extract_claims(claim_text);
    let report = verifier.verify_claims(&claims, &sources);

    // Concessive markers should prevent false-positive entailment and triage to unverified/ambiguous
    assert_ne!(report.claims[0].status, VerificationStatus::Entailed);
    assert!(
        report.claims[0].confidence_score.expect("claim checked against sources must carry a confidence") <= 0.70,
        "Confidence must be bounded under concessive clauses"
    );
}

#[test]
fn test_authoritative_registry_supersedes_stale_blog_and_is_order_invariant() {
    let extractor = ClaimExtractor::new();
    let verifier = FactVerifier::new();

    let reg = SourceChunk {
        id: "REG-CARGO-tokio".to_string(),
        title: "Verified crates.io Registry: tokio v1.54".to_string(),
        url: "https://crates.io/crates/tokio".to_string(),
        content: "Tokio runtime latest stable release is version 1.54 on crates.io.".to_string(),
        integrity_hash: "h_reg".to_string(),
        is_sanitized: true,
    };
    let stale_blog = SourceChunk {
        id: "SRC-BLOG-OLD".to_string(),
        title: "Old 2024 Blog Post".to_string(),
        url: "https://blog.example.org/tokio-old".to_string(),
        content: "Tokio runtime latest stable release is version 1.38 on crates.io.".to_string(),
        integrity_hash: "h_blog".to_string(),
        is_sanitized: true,
    };

    // 1. True claim matching Tier-3 registry must remain Entailed in BOTH orderings ([REG, BLOG] and [BLOG, REG])
    let true_claims = extractor.extract_claims("Tokio runtime latest stable release is version 1.54 on crates.io.");
    let rep_a = verifier.verify_claims(&true_claims, &[reg.clone(), stale_blog.clone()]);
    let rep_b = verifier.verify_claims(&true_claims, &[stale_blog.clone(), reg.clone()]);
    assert_eq!(rep_a.claims[0].status, VerificationStatus::Entailed);
    assert_eq!(rep_b.claims[0].status, VerificationStatus::Entailed);
    assert!(rep_a.claims[0].rationale.contains("AUTHORITATIVE PRECEDENCE"));

    // 2. False claim matching stale Tier-1 blog must STILL be Contradicted by Tier-3 registry
    let false_claims = extractor.extract_claims("Tokio runtime latest stable release is version 1.38 on crates.io.");
    let rep_false = verifier.verify_claims(&false_claims, &[stale_blog.clone(), reg.clone()]);
    assert_eq!(rep_false.claims[0].status, VerificationStatus::Contradicted);

    // 3. Equal-tier conflict (two Tier-1 web sources) must STILL fail closed to Contradicted
    let web_new = SourceChunk {
        id: "SRC-1".to_string(),
        title: "Doc A".to_string(),
        url: "https://docs-a.example.org/tokio".to_string(),
        content: reg.content.clone(),
        integrity_hash: "h_a".to_string(),
        is_sanitized: true,
    };
    let rep_equal = verifier.verify_claims(&true_claims, &[web_new, stale_blog]);
    assert_eq!(rep_equal.claims[0].status, VerificationStatus::Contradicted);
}

