"""Evaluation harness: score a predictions CSV against sample_output.csv.

Metrics: case-level status accuracy, step-level (exact tuple) precision/recall/F1,
field-level accuracy, and sequence accuracy (exact ordered array match).
Usage: python3 code/evaluation/main.py [--pred output_sample.csv] [--gold dataset/sample_output.csv] [-v]
"""
import argparse
import csv
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
FIELDS = ["phase", "system_id", "resource_id", "operation", "state", "evidence_id"]


def load(path):
    return {r["case_id"]: (r["deletion_status"], json.loads(r["steps_json"])) for r in csv.DictReader(open(path, encoding="utf-8"))}


def tup(s):
    return tuple(s.get(f, "") for f in FIELDS)


def evaluate(pred, gold, verbose=False):
    n = len(gold)
    status_ok = seq_ok = 0
    tp = fp = fn = 0
    fld_ok = fld_tot = 0
    bad = []
    for cid, (gs, gsteps) in gold.items():
        ps, psteps = pred.get(cid, ("MISSING", []))
        status_ok += ps == gs
        gt, pt = [tup(s) for s in gsteps], [tup(s) for s in psteps]
        seq_ok += (gt == pt) and ps == gs
        gset, pset = list(gt), list(pt)
        for t in pt:
            if t in gset:
                tp += 1
                gset.remove(t)
            else:
                fp += 1
        fn += len(gset)
        for i, g in enumerate(gsteps):
            for f in FIELDS:
                fld_tot += 1
                if i < len(psteps) and psteps[i].get(f, "") == g.get(f, ""):
                    fld_ok += 1
        if gt != pt or ps != gs:
            bad.append((cid, gs, ps, gt, pt))
    prec = tp / (tp + fp) if tp + fp else 0
    rec = tp / (tp + fn) if tp + fn else 0
    f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0
    out = {"cases": n, "status_accuracy": status_ok / n, "step_precision": prec, "step_recall": rec, "step_f1": f1,
           "field_accuracy_positional": fld_ok / fld_tot if fld_tot else 0, "sequence_accuracy": seq_ok / n}
    if verbose:
        for cid, gs, ps, gt, pt in bad:
            print(f"--- {cid} gold={gs} pred={ps}")
            for t in gt:
                if t not in pt:
                    print("   MISSING ", t)
            for t in pt:
                if t not in gt:
                    print("   EXTRA   ", t)
            if set(gt) == set(pt):
                print("   (same steps, different order)")
    return out


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--pred", default=os.path.join(ROOT, "output_sample.csv"))
    ap.add_argument("--gold", default=os.path.join(ROOT, "dataset", "sample_output.csv"))
    ap.add_argument("-v", action="store_true")
    a = ap.parse_args()
    res = evaluate(load(a.pred), load(a.gold), a.v)
    for k, v in res.items():
        print(f"{k}: {v:.4f}" if isinstance(v, float) else f"{k}: {v}")
