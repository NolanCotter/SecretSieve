//! Lossless streaming matching and redaction.  The scanner retains a bounded
//! tail between reads so ordinary token formats can cross read boundaries.

use regex::bytes::Regex;
use serde::{Deserialize, Serialize};
use std::cmp::Reverse;
use std::io::{self, Read, Write};

pub const DEFAULT_CHUNK_BYTES: usize = 64 * 1024;
/// Built-in and configured patterns must have a practical maximum match length
/// no greater than this value to be detected across chunks.
pub const STREAM_OVERLAP_BYTES: usize = 8 * 1024;
/// A pathological unbounded regex is rejected rather than allowing retained
/// input to grow forever while waiting for a hypothetical match end.
pub const MAX_BUFFERED_BYTES: usize = DEFAULT_CHUNK_BYTES + (2 * STREAM_OVERLAP_BYTES);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Confidence {
    Low,
    Medium,
    High,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Finding {
    pub rule_id: String,
    pub file: String,
    pub line: u64,
    pub column: u64,
    pub match_length: usize,
    pub confidence: Confidence,
}

/// A compiled detector. `capture` selects the sensitive capture group; zero
/// means the complete match. This makes headers retain their useful prefix.
#[derive(Debug, Clone)]
pub struct CompiledRule {
    pub id: String,
    pub confidence: Confidence,
    regex: Regex,
    capture: usize,
}

impl CompiledRule {
    pub fn regex(
        id: impl Into<String>,
        confidence: Confidence,
        pattern: &str,
        capture: usize,
    ) -> Result<Self, regex::Error> {
        Ok(Self {
            id: id.into(),
            confidence,
            regex: Regex::new(pattern)?,
            capture,
        })
    }

    pub fn literal(
        id: impl Into<String>,
        confidence: Confidence,
        value: &[u8],
    ) -> Result<Self, regex::Error> {
        Self::regex(
            id,
            confidence,
            &regex::escape(&String::from_utf8_lossy(value)),
            0,
        )
    }

    fn matches(&self, bytes: &[u8]) -> Vec<RawMatch> {
        self.regex
            .captures_iter(bytes)
            .filter_map(|caps| {
                let range = caps.get(self.capture).or_else(|| caps.get(0))?;
                (!range.is_empty()).then(|| RawMatch {
                    start: range.start(),
                    end: range.end(),
                    rule: self.clone(),
                })
            })
            .collect()
    }
}

#[derive(Debug, Clone)]
struct RawMatch {
    start: usize,
    end: usize,
    rule: CompiledRule,
}

#[derive(Debug, Clone, Copy)]
pub enum MarkerStyle {
    Tagged,
    LengthPreserving,
}

impl MarkerStyle {
    fn marker(self, rule_id: &str, length: usize) -> Vec<u8> {
        match self {
            Self::Tagged => format!("[REDACTED:{rule_id}]").into_bytes(),
            Self::LengthPreserving => vec![b'*'; length],
        }
    }
}

/// Scan `reader` incrementally. It never reads the whole input at once, and
/// only retains an 8 KiB look-behind tail (plus a single chunk).
pub fn redact_stream<R: Read, W: Write + ?Sized>(
    reader: &mut R,
    writer: &mut W,
    file: &str,
    rules: &[CompiledRule],
    style: MarkerStyle,
) -> io::Result<Vec<Finding>> {
    let mut buf = Vec::with_capacity(DEFAULT_CHUNK_BYTES + STREAM_OVERLAP_BYTES);
    let mut incoming = vec![0; DEFAULT_CHUNK_BYTES];
    let mut findings = Vec::new();
    {
        let mut state = ScanState {
            file,
            rules,
            style,
            pos: Position::default(),
            findings: &mut findings,
        };
        loop {
            let read = reader.read(&mut incoming)?;
            if read == 0 {
                break;
            }
            buf.extend_from_slice(&incoming[..read]);
            if buf.len() > STREAM_OVERLAP_BYTES {
                let safe = buf.len() - STREAM_OVERLAP_BYTES;
                let emit_end = safe_emit_end(&buf, rules, safe);
                if emit_end == 0 && buf.len() > MAX_BUFFERED_BYTES {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "detector match exceeds the streaming overlap; use a bounded expression",
                    ));
                }
                write_range(writer, &buf, 0, emit_end, &mut state)?;
                buf.drain(..emit_end);
            }
        }
        let len = buf.len();
        write_range(writer, &buf, 0, len, &mut state)?;
    }
    Ok(findings)
}

fn safe_emit_end(bytes: &[u8], rules: &[CompiledRule], safe: usize) -> usize {
    let mut end = safe;
    for item in find_matches(bytes, rules) {
        if item.start < end && item.end > end {
            end = item.start;
        }
    }
    end
}

fn find_matches(bytes: &[u8], rules: &[CompiledRule]) -> Vec<RawMatch> {
    let mut all: Vec<_> = rules.iter().flat_map(|rule| rule.matches(bytes)).collect();
    all.sort_by_key(|m| (m.start, Reverse(m.end)));
    let mut accepted = Vec::with_capacity(all.len());
    let mut occupied = 0;
    for item in all {
        if item.start >= occupied {
            occupied = item.end;
            accepted.push(item);
        }
    }
    accepted
}

struct ScanState<'a> {
    file: &'a str,
    rules: &'a [CompiledRule],
    style: MarkerStyle,
    pos: Position,
    findings: &'a mut Vec<Finding>,
}

fn write_range<W: Write + ?Sized>(
    writer: &mut W,
    bytes: &[u8],
    start: usize,
    end: usize,
    state: &mut ScanState<'_>,
) -> io::Result<()> {
    let mut cursor = start;
    for m in find_matches(&bytes[start..end], state.rules) {
        let match_start = start + m.start;
        let match_end = start + m.end;
        writer.write_all(&bytes[cursor..match_start])?;
        state.pos.advance(&bytes[cursor..match_start]);
        state.findings.push(Finding {
            rule_id: m.rule.id.clone(),
            file: state.file.to_owned(),
            line: state.pos.line,
            column: state.pos.column,
            match_length: match_end - match_start,
            confidence: m.rule.confidence,
        });
        writer.write_all(&state.style.marker(&m.rule.id, match_end - match_start))?;
        state.pos.advance(&bytes[match_start..match_end]);
        cursor = match_end;
    }
    writer.write_all(&bytes[cursor..end])?;
    state.pos.advance(&bytes[cursor..end]);
    Ok(())
}

struct Position {
    line: u64,
    column: u64,
}
impl Default for Position {
    fn default() -> Self {
        Self { line: 1, column: 1 }
    }
}
impl Position {
    fn advance(&mut self, bytes: &[u8]) {
        if self.line == 0 {
            self.line = 1;
            self.column = 1;
        }
        for &b in bytes {
            if b == b'\n' {
                self.line += 1;
                self.column = 1;
            } else {
                self.column += 1;
            }
        }
    }
}

/// Conservative binary heuristic: NUL or a substantial fraction of controls
/// means callers should skip the file unless their policy explicitly allows it.
pub fn is_probably_binary(sample: &[u8]) -> bool {
    if sample.contains(&0) {
        return true;
    }
    let suspicious = sample
        .iter()
        .filter(|b| **b < 0x09 || (**b > 0x0d && **b < 0x20))
        .count();
    !sample.is_empty() && suspicious * 100 > sample.len() * 3
}

#[cfg(test)]
mod tests {
    use super::*;
    fn rule() -> CompiledRule {
        CompiledRule::literal("TEST", Confidence::High, b"not-a-real-secret").unwrap()
    }
    #[test]
    fn crosses_chunk_boundary_and_never_reports_value() {
        let mut source = vec![b'x'; DEFAULT_CHUNK_BYTES - 5];
        source.extend_from_slice(b"not-a-real-secret\n");
        let mut output = Vec::new();
        let found = redact_stream(
            &mut source.as_slice(),
            &mut output,
            "log",
            &[rule()],
            MarkerStyle::Tagged,
        )
        .unwrap();
        assert!(
            String::from_utf8(output)
                .unwrap()
                .contains("[REDACTED:TEST]")
        );
        assert_eq!(found[0].line, 1);
        assert_eq!(found[0].column, (DEFAULT_CHUNK_BYTES - 5) as u64 + 1);
        assert!(!format!("{:?}", found).contains("not-a-real-secret"));
    }
    #[test]
    fn preserves_crlf_and_invalid_utf8() {
        let mut input = b"first\r\nnot-a-real-secret\r\n".to_vec();
        input.push(0xff);
        let mut out = Vec::new();
        redact_stream(
            &mut input.as_slice(),
            &mut out,
            "x",
            &[rule()],
            MarkerStyle::Tagged,
        )
        .unwrap();
        assert!(out.ends_with(&[0xff]));
        assert!(out.windows(2).any(|w| w == b"\r\n"));
    }
    #[test]
    fn overlapping_prefers_longest_first() {
        let a = CompiledRule::literal("SHORT", Confidence::High, b"abc").unwrap();
        let b = CompiledRule::literal("LONG", Confidence::High, b"abcdef").unwrap();
        let mut out = Vec::new();
        let f = redact_stream(
            &mut &b"abcdef"[..],
            &mut out,
            "x",
            &[a, b],
            MarkerStyle::Tagged,
        )
        .unwrap();
        assert_eq!(f[0].rule_id, "LONG");
    }
    #[test]
    fn unicode_and_very_long_lines_preserve_structure() {
        let mut input = "before-λ=".as_bytes().to_vec();
        input.extend(std::iter::repeat_n(b'x', 200_000));
        input.extend_from_slice(b" not-a-real-secret\nafter\n");
        let mut out = Vec::new();
        let found = redact_stream(
            &mut input.as_slice(),
            &mut out,
            "x",
            &[rule()],
            MarkerStyle::Tagged,
        )
        .unwrap();
        assert_eq!(found.len(), 1);
        assert!(out.ends_with(b"\nafter\n"));
    }
    #[test]
    fn binary_heuristic_is_conservative() {
        assert!(is_probably_binary(b"abc\0def"));
        assert!(!is_probably_binary(b"plain text\r\n"));
    }
    #[test]
    fn unbounded_detector_fails_before_unbounded_buffering() {
        let rule = CompiledRule::regex("BAD", Confidence::Low, r"(?s).+", 0).unwrap();
        let input = vec![b'x'; MAX_BUFFERED_BYTES + DEFAULT_CHUNK_BYTES];
        let err = redact_stream(
            &mut input.as_slice(),
            &mut Vec::new(),
            "x",
            &[rule],
            MarkerStyle::Tagged,
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }
}
