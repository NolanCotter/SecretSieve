//! Reports contain location metadata only: never the matched bytes or line text.

use secretsieve_core::Finding;
use serde::Serialize;

pub fn json(findings: &[Finding]) -> Result<String, serde_json::Error> {
    serde_json::to_string_pretty(findings)
}

#[derive(Serialize)]
struct Sarif<'a> {
    version: &'static str,
    #[serde(rename = "$schema")]
    schema: &'static str,
    runs: Vec<Run<'a>>,
}
#[derive(Serialize)]
struct Run<'a> {
    tool: Tool<'a>,
    results: Vec<ResultItem<'a>>,
}
#[derive(Serialize)]
struct Tool<'a> {
    driver: Driver<'a>,
}
#[derive(Serialize)]
struct Driver<'a> {
    name: &'static str,
    information_uri: &'static str,
    rules: Vec<SarifRule<'a>>,
}
#[derive(Serialize)]
struct SarifRule<'a> {
    id: &'a str,
    short_description: Message<'a>,
}
#[derive(Serialize)]
struct ResultItem<'a> {
    rule_id: &'a str,
    level: &'static str,
    message: Message<'static>,
    locations: Vec<Location<'a>>,
}
#[derive(Serialize)]
struct Message<'a> {
    text: &'a str,
}
#[derive(Serialize)]
struct Location<'a> {
    physical_location: Physical<'a>,
}
#[derive(Serialize)]
struct Physical<'a> {
    artifact_location: Artifact<'a>,
    region: Region,
}
#[derive(Serialize)]
struct Artifact<'a> {
    uri: &'a str,
}
#[derive(Serialize)]
struct Region {
    start_line: u64,
    start_column: u64,
    char_length: usize,
}

pub fn sarif(findings: &[Finding]) -> Result<String, serde_json::Error> {
    let mut ids: Vec<&str> = findings.iter().map(|f| f.rule_id.as_str()).collect();
    ids.sort_unstable();
    ids.dedup();
    let rules = ids
        .iter()
        .map(|id| SarifRule {
            id,
            short_description: Message {
                text: "Sensitive value redacted or detected",
            },
        })
        .collect();
    let results = findings
        .iter()
        .map(|f| ResultItem {
            rule_id: &f.rule_id,
            level: match f.confidence {
                secretsieve_core::Confidence::High => "error",
                secretsieve_core::Confidence::Medium => "warning",
                secretsieve_core::Confidence::Low => "note",
            },
            message: Message {
                text: "Sensitive value detected",
            },
            locations: vec![Location {
                physical_location: Physical {
                    artifact_location: Artifact { uri: &f.file },
                    region: Region {
                        start_line: f.line,
                        start_column: f.column,
                        char_length: f.match_length,
                    },
                },
            }],
        })
        .collect();
    serde_json::to_string_pretty(&Sarif {
        version: "2.1.0",
        schema: "https://json.schemastore.org/sarif-2.1.0.json",
        runs: vec![Run {
            tool: Tool {
                driver: Driver {
                    name: "SecretSieve",
                    information_uri: "https://github.com/NolanCotter/SecretSieve",
                    rules,
                },
            },
            results,
        }],
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use secretsieve_core::Confidence;
    #[test]
    fn reports_do_not_contain_secret_material() {
        let f = Finding {
            rule_id: "SS001".into(),
            file: "x".into(),
            line: 1,
            column: 2,
            match_length: 42,
            confidence: Confidence::High,
        };
        let rendered = format!(
            "{}{}",
            json(std::slice::from_ref(&f)).unwrap(),
            sarif(&[f]).unwrap()
        );
        assert!(!rendered.contains("not-a-real-secret"));
        assert!(rendered.contains("match_length"));
    }
}
