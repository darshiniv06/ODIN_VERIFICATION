"""
Precision / Recall computation against a labeled dataset (spec §11 item 10,
§3 "raw vs verified" dashboard comparison, and the "Precision/Recall Story"
slide).

This is deliberately self-contained and runnable without live sqlmap/
dalfox/wapiti installs or a running Juice Shop/DVWA/WebGoat instance: each
labeled case's URL carries the same `mock_sqli=true|false` / `vuln`|`clean`
trigger convention the adapters already use for their built-in mock mode
(see app/hubs/_sqlmap_impl.py::_execute_mock and
app/hubs/_dalfox_impl.py::_execute_mock), so `python scripts/precision_recall.py`
produces a real, reproducible number in any environment -- CI included.

Point LABELED_DATASET_PATH (or --dataset) at a JSON file of the same shape
to score against real DVWA/Juice Shop/WebGoat findings once tools/targets
are available; scripts/rigorous_juice_shop_regression.py's TEST_CASES are
the natural source for a live-target version of this file.

Usage:
    python scripts/precision_recall.py [--dataset PATH] [--out PATH]

Ground-truth dataset schema (list of objects):
    {
        "title": "SQL Injection",
        "vulnerability_type": "SQL_INJECTION",   # or XSS / CSRF
        "url": "http://127.0.0.1:3000/product?id=10&mock_sqli=true",
        "method": "GET",
        "parameter": "id",
        "scanner": "ZAP",
        "expected_verdict": "TRUE_POSITIVE"      # TRUE_POSITIVE | FALSE_POSITIVE | UNVERIFIABLE
    }
"""
import argparse
import json
import sys
from collections import defaultdict
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from app.models.database import SessionLocal, Base, engine  # noqa: E402
from app.normalization.normalizer import Normalizer  # noqa: E402
from app.orchestration.verification_orchestrator import VerificationOrchestrator  # noqa: E402

LABELED_DATASET_PATH = PROJECT_ROOT / "tests" / "fixtures" / "labeled_findings.json"
DEFAULT_OUTPUT_PATH = PROJECT_ROOT / "precision_recall_report.json"

# The "positive" class for precision/recall purposes is TRUE_POSITIVE --
# i.e. "the rule engine correctly says this is exploitable."
POSITIVE = "TRUE_POSITIVE"


def load_dataset(path: Path) -> list:
    if not path.exists():
        raise FileNotFoundError(
            f"Labeled dataset not found at {path}. Run with --dataset to point "
            f"at a different file, or see tests/fixtures/labeled_findings.json "
            f"for the expected schema."
        )
    with path.open("r", encoding="utf-8") as f:
        return json.load(f)


def score_case(case: dict, db) -> dict:
    raw_finding = {
        "scanner": case.get("scanner", "ZAP"),
        "title": case["title"],
        "severity": case.get("severity", "Medium"),
        "confidence": case.get("confidence", "Medium"),
        "url": case["url"],
        "method": case.get("method", "GET"),
        "parameter": case.get("parameter", ""),
        "evidence": case.get("evidence", ""),
        "raw_finding": {"cweid": case.get("cweid")},
    }

    finding_obj = Normalizer.normalize_finding(raw_finding, case["_serial"])
    finding_obj.vulnerability_type = case["vulnerability_type"]  # trust the label over title-sniffing
    db.add(finding_obj)
    db.flush()

    req_obj = Normalizer.create_verification_request(finding_obj)
    db.add(req_obj)
    db.flush()

    result = VerificationOrchestrator.execute_verification(req_obj, db)

    return {
        "title": case["title"],
        "vulnerability_type": case["vulnerability_type"],
        "url": case["url"],
        "expected_verdict": case["expected_verdict"],
        "actual_verdict": result.status,
        "match": result.status == case["expected_verdict"],
        "reason": result.reason,
    }


def compute_confusion(scored: list) -> dict:
    """TP/FP/FN/TN with TRUE_POSITIVE as the positive class."""
    tp = fp = fn = tn = 0
    for row in scored:
        expected_is_pos = row["expected_verdict"] == POSITIVE
        actual_is_pos = row["actual_verdict"] == POSITIVE
        if expected_is_pos and actual_is_pos:
            tp += 1
        elif (not expected_is_pos) and actual_is_pos:
            fp += 1
        elif expected_is_pos and (not actual_is_pos):
            fn += 1
        else:
            tn += 1
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn}


def compute_metrics(confusion: dict) -> dict:
    tp, fp, fn, tn = confusion["tp"], confusion["fp"], confusion["fn"], confusion["tn"]
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    total = tp + fp + fn + tn
    accuracy = (tp + tn) / total if total else 0.0
    return {
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1_score": round(f1, 4),
        "accuracy": round(accuracy, 4),
        **confusion,
    }


def run(dataset_path: Path, output_path: Path) -> dict:
    Base.metadata.create_all(bind=engine)
    dataset = load_dataset(dataset_path)
    for i, case in enumerate(dataset, start=1):
        case["_serial"] = i

    db = SessionLocal()
    scored = []
    try:
        for case in dataset:
            scored.append(score_case(case, db))
        db.commit()
    finally:
        db.close()

    overall_confusion = compute_confusion(scored)
    overall_metrics = compute_metrics(overall_confusion)

    per_class = defaultdict(list)
    for row in scored:
        per_class[row["vulnerability_type"]].append(row)

    per_class_metrics = {
        vuln_type: compute_metrics(compute_confusion(rows))
        for vuln_type, rows in per_class.items()
    }

    accuracy_matches = sum(1 for r in scored if r["match"])

    report = {
        "dataset": str(dataset_path),
        "total_cases": len(scored),
        "exact_verdict_matches": accuracy_matches,
        "exact_match_rate": round(accuracy_matches / len(scored), 4) if scored else 0.0,
        "overall": overall_metrics,
        "by_vulnerability_class": per_class_metrics,
        "cases": scored,
    }

    output_path.write_text(json.dumps(report, indent=2))
    return report


def print_summary(report: dict):
    print("=" * 70)
    print(" PRECISION / RECALL REPORT")
    print("=" * 70)
    print(f"Dataset: {report['dataset']}")
    print(f"Total labeled cases: {report['total_cases']}")
    print(f"Exact verdict match rate: {report['exact_match_rate'] * 100:.1f}%")
    print()
    o = report["overall"]
    print(f"Overall  -- precision: {o['precision']:.3f}  recall: {o['recall']:.3f}  "
          f"f1: {o['f1_score']:.3f}  accuracy: {o['accuracy']:.3f}  "
          f"(TP={o['tp']} FP={o['fp']} FN={o['fn']} TN={o['tn']})")
    print()
    for vuln_type, m in report["by_vulnerability_class"].items():
        print(f"{vuln_type:16s} -- precision: {m['precision']:.3f}  recall: {m['recall']:.3f}  "
              f"f1: {m['f1_score']:.3f}  (TP={m['tp']} FP={m['fp']} FN={m['fn']} TN={m['tn']})")
    print()
    mismatches = [r for r in report["cases"] if not r["match"]]
    if mismatches:
        print(f"{len(mismatches)} mismatch(es):")
        for r in mismatches:
            print(f"  - [{r['vulnerability_type']}] {r['title']}: expected {r['expected_verdict']}, "
                  f"got {r['actual_verdict']} ({r['url']})")
    print("=" * 70)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", type=Path, default=LABELED_DATASET_PATH)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUTPUT_PATH)
    args = parser.parse_args()

    report = run(args.dataset, args.out)
    print_summary(report)
    print(f"\nFull report written to: {args.out}")
