//! A deliberately small, reviewable set of built-in detectors.  Detector
//! metadata is public so UIs and `secretsieve explain` never need to conceal
//! behavior behind a giant expression list.

use regex::Regex;
use secretsieve_core::{CompiledRule, Confidence};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::env;

#[derive(Debug, Clone, Serialize)]
pub struct RuleDefinition {
    pub id: &'static str,
    pub description: &'static str,
    pub confidence: Confidence,
    pub false_positive_notes: &'static str,
}

pub const BUILTINS: &[RuleDefinition] = &[
    RuleDefinition {
        id: "SS001",
        description: "AWS access-key identifier",
        confidence: Confidence::High,
        false_positive_notes: "May match deliberately fabricated examples; use rule disabling for fixtures.",
    },
    RuleDefinition {
        id: "SS002",
        description: "GitHub personal, OAuth, server, or refresh token format",
        confidence: Confidence::High,
        false_positive_notes: "May match synthetic tokens with the same prefix and length.",
    },
    RuleDefinition {
        id: "SS003",
        description: "Private-key PEM header",
        confidence: Confidence::High,
        false_positive_notes: "Public documentation containing a header is also matched; only the header is redacted.",
    },
    RuleDefinition {
        id: "SS004",
        description: "Authorization header credential",
        confidence: Confidence::High,
        false_positive_notes: "Authorization examples are intentionally treated as sensitive.",
    },
    RuleDefinition {
        id: "SS005",
        description: "Cookie header value",
        confidence: Confidence::Medium,
        false_positive_notes: "Can redact harmless sample cookies; disable where log fidelity is more important.",
    },
    RuleDefinition {
        id: "SS006",
        description: "URL user-info credentials",
        confidence: Confidence::High,
        false_positive_notes: "URLs that intentionally demonstrate user-info are matched.",
    },
    RuleDefinition {
        id: "SS007",
        description: "Common password, token, secret, or API-key assignment",
        confidence: Confidence::Medium,
        false_positive_notes: "Configuration examples and non-secret identifiers can match.",
    },
];

#[derive(Debug, Clone, Deserialize, Serialize, Default)]
#[serde(default)]
pub struct Config {
    pub include: Vec<String>,
    pub exclude: Vec<String>,
    /// Regexes matched against environment variable names whose non-empty values
    /// should be included as exact literals.
    pub environment_name_patterns: Vec<String>,
    pub literal_values: Vec<String>,
    pub custom_regexes: Vec<CustomRegex>,
    pub enable_rules: Vec<String>,
    pub disable_rules: Vec<String>,
    pub confidence_threshold: Option<Confidence>,
    pub marker_style: Option<String>,
    pub max_file_bytes: Option<u64>,
    pub max_files: Option<usize>,
    pub allow_binary: bool,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct CustomRegex {
    pub id: String,
    pub pattern: String,
    #[serde(default)]
    pub confidence: Option<Confidence>,
    #[serde(default)]
    pub capture: usize,
    #[serde(default)]
    pub description: Option<String>,
}

impl Config {
    pub fn parse(input: &str) -> Result<Self, toml::de::Error> {
        toml::from_str(input)
    }
    pub fn example() -> &'static str {
        r#"# SecretSieve configuration
include = ["**/*.log", "**/*.txt"]
exclude = ["target/**", ".git/**"]
environment_name_patterns = ["(?i)^(api[_-]?key|token|password|secret)$"]
literal_values = []
disable_rules = []
confidence_threshold = "medium"
marker_style = "tagged" # or "length-preserving"
max_file_bytes = 1073741824
max_files = 10000
allow_binary = false

[[custom_regexes]]
id = "ORG001"
pattern = "org_token_[A-Za-z0-9]{24}"
confidence = "high"
capture = 0
description = "Organization token format"
"#
    }

    pub fn compile(&self) -> Result<Vec<CompiledRule>, String> {
        let disabled: HashSet<_> = self.disable_rules.iter().map(String::as_str).collect();
        let enabled: HashSet<_> = self.enable_rules.iter().map(String::as_str).collect();
        let allow = |id: &str, confidence: Confidence| {
            !disabled.contains(id)
                && (enabled.is_empty() || enabled.contains(id))
                && self
                    .confidence_threshold
                    .is_none_or(|min| confidence >= min)
        };
        let mut out = Vec::new();
        let add = |out: &mut Vec<CompiledRule>, id, conf, pattern, capture| -> Result<(), String> {
            if allow(id, conf) {
                out.push(
                    CompiledRule::regex(id, conf, pattern, capture)
                        .map_err(|e| format!("{id}: {e}"))?,
                );
            }
            Ok(())
        };
        add(&mut out, "SS001", Confidence::High, r"AKIA[0-9A-Z]{16}", 0)?;
        add(
            &mut out,
            "SS002",
            Confidence::High,
            r"gh[pousr]_[A-Za-z0-9]{36,255}",
            0,
        )?;
        add(
            &mut out,
            "SS003",
            Confidence::High,
            r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----",
            0,
        )?;
        add(
            &mut out,
            "SS004",
            Confidence::High,
            r"(?mi)^authorization:\s*(?:bearer|basic|token)\s+([^\r\n]+)",
            1,
        )?;
        add(
            &mut out,
            "SS005",
            Confidence::Medium,
            r"(?mi)^cookie:\s*([^\r\n]+)",
            1,
        )?;
        add(
            &mut out,
            "SS006",
            Confidence::High,
            r"(?i)\b[a-z][a-z0-9+.-]*://[^/\s:@]+:([^/\s@]+)@",
            1,
        )?;
        add(
            &mut out,
            "SS007",
            Confidence::Medium,
            r#"(?i)\b(?:password|passwd|pwd|api[_-]?key|secret|token)\s*[:=]\s*[\"']?([^\s\"';&,]+)"#,
            1,
        )?;
        for literal in &self.literal_values {
            if !literal.is_empty() {
                out.push(
                    CompiledRule::literal("CFG_LITERAL", Confidence::High, literal.as_bytes())
                        .map_err(|e| e.to_string())?,
                );
            }
        }
        for name_pattern in &self.environment_name_patterns {
            let name_re =
                Regex::new(name_pattern).map_err(|e| format!("environment name pattern: {e}"))?;
            for (name, value) in env::vars() {
                if name_re.is_match(&name) && !value.is_empty() {
                    out.push(
                        CompiledRule::literal(
                            format!("ENV_{name}"),
                            Confidence::High,
                            value.as_bytes(),
                        )
                        .map_err(|e| e.to_string())?,
                    );
                }
            }
        }
        for custom in &self.custom_regexes {
            if custom.id.trim().is_empty() {
                return Err("custom regex id cannot be empty".into());
            }
            let confidence = custom.confidence.unwrap_or(Confidence::Medium);
            if allow(&custom.id, confidence) {
                out.push(
                    CompiledRule::regex(&custom.id, confidence, &custom.pattern, custom.capture)
                        .map_err(|e| format!("{}: {e}", custom.id))?,
                );
            }
        }
        Ok(out)
    }
}

pub fn explain(id: &str) -> Option<&'static RuleDefinition> {
    BUILTINS.iter().find(|r| r.id.eq_ignore_ascii_case(id))
}

#[cfg(test)]
mod tests {
    use super::*;
    use secretsieve_core::{MarkerStyle, redact_stream};
    #[test]
    fn every_builtin_has_complete_metadata() {
        for rule in BUILTINS {
            assert!(!rule.description.is_empty());
            assert!(!rule.false_positive_notes.is_empty());
        }
    }
    #[test]
    fn urls_redact_only_password() {
        let config = Config::default();
        let rules = config.compile().unwrap();
        let mut out = Vec::new();
        let findings = redact_stream(
            &mut b"https://build:not-a-real-password@example.test/a".as_slice(),
            &mut out,
            "x",
            &rules,
            MarkerStyle::Tagged,
        )
        .unwrap();
        assert!(
            String::from_utf8(out)
                .unwrap()
                .contains("build:[REDACTED:SS006]@")
        );
        assert_eq!(findings[0].rule_id, "SS006");
    }
    #[test]
    fn invalid_custom_regex_is_rejected() {
        assert!(
            Config {
                custom_regexes: vec![CustomRegex {
                    id: "x".into(),
                    pattern: "(".into(),
                    confidence: None,
                    capture: 0,
                    description: None
                }],
                ..Config::default()
            }
            .compile()
            .is_err()
        );
    }
}
