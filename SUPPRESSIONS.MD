# Suppressions

Suppressions are provided as a `suppressions` array in the JSON payload sent to `POST /register` or `POST /register/<swarm>`. This service does not directly read an external suppressions file; callers must include the supported fields in the registration payload.

```json
{
  "name": "example",
  "version": "1.0",
  "suppressions": [
    {
      "vulnerabilityName": "CVE-2024-12345",
      "state": "FALSE_POSITIVE",
      "justification": "CODE_NOT_PRESENT",
      "response": "NOT_SET",
      "details": "The vulnerable code is not included."
    }
  ]
}
```

## Processed fields

Each suppression is an object with these string fields:

| Field | Behavior |
| --- | --- |
| `vulnerabilityName` | Vulnerability ID to match. Entries with an empty or whitespace-only name are skipped. |
| `state` | Analysis state; defaults to `NOT_SET` when omitted, empty, or whitespace-only. |
| `justification` | Analysis justification; defaults to `NOT_SET` when omitted, empty, or whitespace-only. |
| `response` | Analysis response; defaults to `NOT_SET` when omitted, empty, or whitespace-only. |
| `details` | Analysis details sent to Dependency-Track; defaults to an empty string. |

The model defines the following analysis values:

- `state`: `EXPLOITABLE`, `IN_TRIAGE`, `FALSE_POSITIVE`, `NOT_AFFECTED`, `RESOLVED`, `NOT_SET`.
- `justification`: `CODE_NOT_PRESENT`, `CODE_NOT_REACHABLE`, `REQUIRES_CONFIGURATION`, `REQUIRES_DEPENDENCY`, `REQUIRES_ENVIRONMENT`, `PROTECTED_BY_COMPILER`, `PROTECTED_AT_RUNTIME`, `PROTECTED_AT_PERIMETER`, `PROTECTED_BY_MITIGATING_CONTROL`, `NOT_SET`.
- `response`: `CAN_NOT_FIX`, `WILL_NOT_FIX`, `UPDATE`, `ROLLBACK`, `WORKAROUND_AVAILABLE`, `NOT_SET`.

The service passes nonempty values through without validating them; Dependency-Track determines whether it accepts them.

## Matching and limitations

The service fetches the project's BOM and compares `vulnerabilityName` with each component vulnerability's ID, after trimming surrounding whitespace from both. Matching is case-sensitive and exact. Every matching component vulnerability receives the specified analysis; an unmatched ID causes no update. Existing analyses with the same state, justification, response, and details are left unchanged.

The fields `packageUrl`, `packageUrlRegex`, and `notes` are recognized and stored, but are not used to filter matches or populate the analysis. In particular, package selectors do **not** limit an entry to a particular component. Other suppression-file fields are not processed. The service sends analysis fields, not an explicit Dependency-Track suppression flag.