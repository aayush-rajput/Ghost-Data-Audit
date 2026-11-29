# Ghost Data Still Exists — deletion audit agent

Deterministic evidence-reconstruction pipeline (no LLM calls in the final run). Python 3.10+, standard library only;
`tesseract` and `pdftotext` are used for screenshots/PDFs (cached under `code/.ocr_cache`).

## Run
```
python3 code/main.py            # audits dataset/deletion_requests.csv -> ./output.csv (518 rows)
python3 code/main.py --sample   # audits the 32 sample requests     -> ./output_sample.csv
python3 code/evaluation/main.py -v          # score output_sample.csv against dataset/sample_output.csv
python3 code/evaluation/custom_cases.py     # 7 additional hand-written evaluation cases
```


## Approach (code/ghost)
1. `extract.py` normalizes every evidence file (SQL snapshots executed with sqlite, JSON bundles/exports,
   four log dialects, text handover, plus OCR/PDF in `ocr.py`) into *observations*: resource, type, state,
   identifier tokens (emails, hashes, phones, `user_N`), capture and observation time. It also records which
   files fully *cover* a system (so a missing row in a covering snapshot proves absence).
2. `analyze.py` resolves the request email to a person via current identity plus `user_audit_log.csv`
   history (old emails/hashes/phones), then finds the person's resources:
   * ownership uses all evidence regardless of date (an identifier seen anywhere ties a resource to the person);
   * state uses only evidence captured and observed at or before `audit_at` (latest wins; within one capture the
     least-compliant copy wins, which models replication drift between primary/replicas);
   * identifier-free records (404 account lookups, already-anonymized analytics) are assigned from the deletion
     worker's activity: same day as `reported_at`, unowned, appears in nearby evidence, ties broken by case order;
   * non-deletion intent: privacy-intake `CLASSIFY_REQUEST` events joined through evidence, plus explicit wording.
3. Policy (`deletion_rules.csv`) maps each record type/state to finding → remediation → verification
   (delete / redact / anonymize / retain / disable flow / block restore). Steps are sorted by phase, operation
   order, `system_id`, `resource_id`; remediation/verification of INCOMPLETE cases carry empty evidence ids.

No case ids, labels or file names are hardcoded; behaviour derives from the data and rules files.


## Evaluation
See `code/evaluation/evaluation_report.md` and `code/evaluation/usage_report.md`.
