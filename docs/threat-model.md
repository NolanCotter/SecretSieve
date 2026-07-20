# Threat model

SecretSieve protects against accidental onward disclosure of credential-like text in files and byte streams: CI output, terminal captures, support bundles, and text artifacts. It preserves surrounding structure so redacted output remains useful for diagnosis.

It does not prevent a compromised host, malicious process, terminal recorder, or CI service from reading source material before redaction. It is not an access-control system, DLP product, or a proof of absence. Evasion through unsupported encodings, transformed values, unknown formats, or patterns longer than the configured streaming overlap remains possible. Binary inputs are skipped by default because interpreting them as text is unsafe and noisy.

Operators should minimize secret exposure, use scoped/short-lived credentials, restrict artifact access, and rotate any value suspected of prior exposure.
