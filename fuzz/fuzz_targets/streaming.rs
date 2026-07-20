#![no_main]
use libfuzzer_sys::fuzz_target;
use secretsieve_core::{redact_stream, CompiledRule, Confidence, MarkerStyle};

fuzz_target!(|data: &[u8]| {
    let rule = CompiledRule::literal("FUZZ", Confidence::High, b"not-a-real-fuzz-value").unwrap();
    let mut output = Vec::new();
    let mut input = data;
    let findings = redact_stream(&mut input, &mut output, "fuzz", &[rule], MarkerStyle::Tagged).unwrap();
    assert!(findings.iter().all(|f| f.match_length > 0));
});
