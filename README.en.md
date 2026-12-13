# Privacy Compliance (privacy-compliance)

A self-assessment tool for small and medium businesses: feed it a data-flow register and
policy evidence, get back a **data processing remediation action plan**. It performs a
compliance check-up, not legal advice, and does not replace a regulator's determination.

## What it does

1. **Code computes first**: detects applicable check items from data flows (26 items across
   PIPL and GDPR), verifies evidence units, then derives status (met / partial / missing),
   severity, blocking flags, risk score, and conclusion.
2. **Code fixes the order**: remediation tiers P1/P2/P3 plus 18 dependency rules
   (notice before consent, impact assessment before cross-border transfer, etc.).
3. **Model writes within bounds**: the runtime model drafts risk points, action details, and
   remediation wording, subject to seven gate families.
4. **Human confirms**: action details can be edited; edits re-run the same gates and are
   logged. Confirmation recomputes input, hard-fact, model-output digests and checks the
   final hash.

## Quick start

```bash
uv venv .venv && uv pip install -e ".[dev]"
.venv/bin/privacy_compliance doctor
.venv/bin/privacy_compliance intake -i examples/privacy-compliance-case.json -o facts.json
export LLM_BASE_URL=... LLM_MODEL=... LLM_API_KEY=...
.venv/bin/privacy_compliance review -i examples/privacy-compliance-case.json -o bundle.json
.venv/bin/privacy_compliance confirm -i examples/privacy-compliance-case.json \
  -b bundle.json -o record.json
.venv/bin/privacy_compliance export -a <assessment_id> -f md -o assessment.md
uvicorn privacy_compliance.iface.web:app --port 8768
```

Exit codes: 2 invalid input, 3 model unconfigured, 4 model call failed, 5 output rejected.

## Boundaries

- Applicability, status, severity, risk score, and ordering are computed by code and cannot
  be rewritten by the model.
- Gate families: key set, severity equality, flow scope, ordering, coverage, numbers, wording.
- The bundled sample is synthetic; production use requires authorized data with source versions.
- Not legal advice.

## Author

Genevieve Archer · GitHub @wuGenevieve Archer105-jpg · JohnAbuhl@outlook.com
