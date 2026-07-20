# Writing a detector

Built-ins live in `secretsieve-rules`. Each one must have a stable `SSnnn` ID, plain-language description, confidence, and false-positive notes in `BUILTINS`. The matcher is then added explicitly to `Config::compile`; this deliberate duplication makes review easy and prevents a giant unreviewable regex list.

Prefer structured, provider-independent formats and capture only the sensitive part of a context-bearing pattern (for example, the value after an HTTP header). Avoid broad entropy matching. Add positive, negative, overlapping, Unicode, CRLF/LF, malformed-byte, and chunk-boundary coverage as appropriate. Fixtures must use synthetic placeholders such as `<example-value>`, never credentials.

All matchers must have a practical maximum match length no more than 8 KiB, the stream overlap. If a format cannot meet that constraint, redesign the detector around a bounded sensitive capture.
