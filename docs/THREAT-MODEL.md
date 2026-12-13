# Threat model

| Threat | Mitigation |
|---|---|
| A field outside the contract crosses | Allow-list: only declared `fields` pass; property test |
| Over-permissive contract | `contract lint`, `contract diff`, mandatory version |
| Data smuggled in field names | Unknown fields are only counted; names are never logged or hashed |
| Handoff values leaking in errors | Findings carry only code, action and contract names; property test |
| ReDoS in contract patterns | RE2 (linear time); backreferences and lookaround rejected |
| YAML bomb | Aliases forbidden, 256 KiB limit, `safe_load` |
| Ambiguous JSON | Duplicate keys and `NaN`/`Infinity` rejected, 1 MiB limit |
| Type confusion | Strict types, scalars only, valid UTF-8 |

## Not covered

- Content inspection: a national ID inside an allowed text field will cross.
- Source authentication, signing and replay protection.
- A broad `pattern` lets data through; the linter only warns about `.*` / `.+`.
- The sensitive-name warning is a heuristic based on field names.

## Design decisions

- Unknown fields are dropped; forbidden fields block the whole handoff.
- An allowed field with an invalid shape blocks the handoff: a partial report is worse than an explicit rejection.
- When a handoff is blocked, nothing crosses.
