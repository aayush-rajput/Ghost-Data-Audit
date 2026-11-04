#!/usr/bin/env python3
"""Ghost Data deletion auditor.

python3 code/main.py                       -> audits dataset/deletion_requests.csv, writes ./output.csv
python3 code/main.py --sample              -> audits dataset/sample_deletion_requests.csv, writes ./output_sample.csv
"""
import argparse
import csv
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)

from ghost import extract, analyze  # noqa: E402


def run(requests_csv, out_csv, dataset_dir):
    obs = extract.load_all(dataset_dir, ocr=_ocr())
    world = analyze.World(dataset_dir, obs)
    rows = []
    cases = analyze.read_csv(requests_csv)
    world.prepare(cases)
    # pass 1: which cases look compliant (needed to place already-anonymized analytics profiles)
    prelim = {}
    for case in cases:
        st, steps, user = analyze.analyze_case(world, case)
        tomb = any(s_["system_id"] == "identity_service" for s_ in steps)
        prelim[case["case_id"]] = "COMPLETE_LIKE" if (st == "COMPLETE" and not tomb) else st
    world.prepare_analytics(cases, prelim)
    for case in cases:
        status, steps, user = analyze.analyze_case(world, case)
        rows.append((case["case_id"], status, steps))
    rows.sort(key=lambda r: r[0])
    with open(out_csv, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f, lineterminator="\n")
        w.writerow(["case_id", "deletion_status", "steps_json"])
        for cid, st, steps in rows:
            clean = [{k: s[k] for k in ("step_no", "phase", "system_id", "resource_id", "operation", "state", "evidence_id")} for s in steps]
            w.writerow([cid, st, json.dumps(clean, ensure_ascii=False, separators=(",", ":"))])
    return len(rows)


def _ocr():
    try:
        from ghost import ocr
        return ocr.extract_obs
    except Exception:
        return None


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--sample", action="store_true")
    ap.add_argument("--dataset", default=os.path.join(ROOT, "dataset"))
    a = ap.parse_args()
    if a.sample:
        n = run(os.path.join(a.dataset, "sample_deletion_requests.csv"), os.path.join(ROOT, "output_sample.csv"), a.dataset)
    else:
        n = run(os.path.join(a.dataset, "deletion_requests.csv"), os.path.join(ROOT, "output.csv"), a.dataset)
    print("rows written:", n)
