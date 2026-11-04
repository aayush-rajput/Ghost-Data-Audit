# Token usage and cost (final full-dataset run that produced output.csv)

| Item | Value |
| --- | --- |
| Model providers / models used at run time | **None** — the final run is fully deterministic code plus local Tesseract/pdftotext OCR |
| Model calls | 0 |
| Input tokens | 0 |
| Output tokens | 0 |
| Total tokens (518 requests) | 0 |
| Average tokens per request | 0 |
| Estimated total cost | USD 0.00 |
| Estimated cost per request | USD 0.00 |

Per-model totals: not applicable (no models). Overall totals equal the figures above.
Wall-clock for the 518-case run is about one second after the one-off OCR (cached in `code/.ocr_cache`).

Development note: the pipeline was built interactively with Claude Code (claude-sonnet-5-5); that assistance is
documented in `log.txt` and is not part of the run that produced `output.csv`.
