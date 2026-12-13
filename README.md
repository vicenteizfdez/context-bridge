# context-bridge

**Contract-based handoffs between AI agents.** When one agent passes context to another (for example, Support → Engineering), only what an explicit contract allows gets through. Self-hosted, no LLM calls, no third-party API keys.

## Features

- Allow-list contracts per source → destination pair: declared fields pass, unknown ones are dropped, forbidden ones block the whole handoff.
- Strict schema validation of each field (types, lengths, enums, RE2 patterns).
- Contract linter that flags permissive settings, and a diff that shows what a change opens up.
- Hardened parsing: duplicate JSON keys, `NaN`, YAML aliases and oversized inputs are rejected.
- Findings and messages never include handoff values or unknown field names.

## Try it

Requires Python 3.12+. CLI messages are in Spanish.

```bash
python3 -m venv ~/.venvs/context-bridge && source ~/.venvs/context-bridge/bin/activate
pip install -e ".[dev]"

context-bridge contract lint  contracts/examples/support_to_engineering.yaml
context-bridge contract diff  old.yaml new.yaml
context-bridge contract check contracts/examples/support_to_engineering.yaml handoff.json
pytest
```

## Limitations

Early-stage project (v0.0.1).

- **Field contents are not inspected:** personal data or secrets inside an allowed text field will pass through. The `scan` and `on_pii` / `on_secret` settings in contracts are not enforced.
- No transport, signing or audit log.
- Not legal advice or a GDPR compliance certification.

See the [threat model](docs/THREAT-MODEL.md).

## License

Apache-2.0. See [`LICENSE`](LICENSE).
