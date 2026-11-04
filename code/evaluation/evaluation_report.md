# Evaluation report

Scored with `python3 code/evaluation/main.py` on the 32 labelled sample cases (`dataset/sample_output.csv`).
The 518 hidden-answer cases cannot be scored locally; they were checked structurally (see below).

## Results (final run, samples)

| Metric | Value |
| --- | --- |
| Case-level status accuracy | 32/32 = **100%** |
| Step precision (exact tuple: phase, system, resource, operation, state, evidence) | 94.4% |
| Step recall | 95.3% |
| Step F1 | 94.9% |
| Field-level accuracy (positional, 6 fields) | 93.1% |
| Sequence accuracy (exact ordered array and status) | 22/32 = 68.8% |

## Full-dataset sanity checks (518 cases)
* 518 rows, sorted by `case_id`, exactly one per request; every `steps_json` parses, step numbers consecutive.
* Status mix: 353 INCOMPLETE, 155 COMPLETE, 10 NOT_APPLICABLE (case_533–case_542, all non-deletion wording, each
  also matching a privacy-intake `CLASSIFY_REQUEST` event); NOT_APPLICABLE rows are `[]`.
* Remediation/verification steps of INCOMPLETE rows have empty `evidence_id`; findings and COMPLETE checks cite evidence.

## Additional evaluation cases (`code/evaluation/custom_cases.py`, 7/7 pass)
1. Changed email: record reachable only through the old email hash is reported and deleted.
2. Sync job recreates data: active flow is reported and `DISABLE_DATA_FLOW` is ordered before dependent deletions.
3. Tombstone with direct identifiers: `REDACT_RECORD`, never delete (stable reference kept).
4. Retained security audit record: verified present, case COMPLETE, evidence cited on every step.
5. Replication drift: primary absent but failover replica present in the same capture -> remaining record.
6. Later evidence does not override earlier state (time gating at `audit_at`).
7. Non-deletion wording (update phone, marketing opt-out, information request) -> NOT_APPLICABLE, while
   "remove any remaining copy of my profile" is still a deletion.

## Failures found and improvements made
| Failure found | Fix | Effect (sample step recall) |
| --- | --- | --- |
| First pass linked only records carrying an identifier | Added time-independent ownership vs time-gated state | 77.7% -> 82.9% |
| Log lookups lost their key (started/completed events differ in key names, 4 line formats) | Pool identifier tokens per trace, parse all dialects | -> 83% |
| Later-captured files overrode state (e.g. post-audit snapshot) | Gate state by manifest capture and observation time | fixed COMPLETE cases being INCOMPLETE |
| Identifier-free account/analytics records had no owner | Assign via deletion-worker activity day, ownership elimination, case order | 83% -> 94% |
| "copy of my profile" wrongly matched non-deletion wording (case_05, case_32) | Tightened intent patterns | status 93.8% -> 100% |
| Support replica copies redacted instead of deleted | Replica/deletion-marker events are remaining records | case_10 fixed |
| Screenshots/PDFs ignored | OCR + data-catalog link events, PDF reference extraction | case_07, case_61 evidence now used |

## Known remaining errors
* Account verification for some cases is mis-assigned when several cases share a report day and the account record has
  no identifier at all (case_06, 18, 20, 21, 23, 29, 30 in samples). An account with no activity record (case_04) is missed.
* An already-anonymized analytics profile is assigned only to otherwise-compliant cases; a few ties remain ambiguous.
* Legal-hold and invoice PDFs are not yet turned into `LEGAL_HOLD_RECORD` steps (resource ids not printed in them).
* The same person can appear in a sample and a main case (case_07 vs case_61); attachment resources then repeat.
