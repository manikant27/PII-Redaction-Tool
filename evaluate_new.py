"""
evaluate.py
Evaluation script for the regex/context-based PII redactor.

Expected files:
    input/Red Herring Prospectus.docx
    pii_redactor.py
    ground_truth.json

Run:
    python evaluate.py
"""

import json
import re
from pathlib import Path
from collections import defaultdict
from docx import Document

INPUT_FILE = Path("input/Red Herring Prospectus.docx")
GROUND_TRUTH_FILE = Path("ground_truth.json")
REPORT_FILE = Path("evaluation_report.md")

# Import the detector from the local pii_redactor.py.
from pii_redactor import detect_pii


def extract_document_text(docx_path):
    """Extract text exactly the same way the evaluator defines document text."""
    doc = Document(str(docx_path))
    parts = []

    for paragraph in doc.paragraphs:
        if paragraph.text.strip():
            parts.append(paragraph.text)

    for table in doc.tables:
        for row in table.rows:
            for cell in row.cells:
                for paragraph in cell.paragraphs:
                    if paragraph.text.strip():
                        parts.append(paragraph.text)

    return "\n".join(parts)


def load_ground_truth(path):
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)

    if isinstance(data, list):
        entities = data
    else:
        entities = data.get("entities", [])

    valid = []
    for e in entities:
        if not all(k in e for k in ("text", "type", "start", "end")):
            continue
        valid.append({
            "text": str(e["text"]),
            "type": str(e["type"]).upper(),
            "start": int(e["start"]),
            "end": int(e["end"]),
        })
    return valid


def validate_ground_truth(entities, document_text):
    """Discard invalid spans instead of silently evaluating impossible offsets."""
    valid = []
    invalid = []

    for e in entities:
        actual = document_text[e["start"]:e["end"]]
        if actual == e["text"]:
            valid.append(e)
        else:
            invalid.append({
                **e,
                "actual_text": actual,
            })

    return valid, invalid


def normalize_type(entity_type):
    """Map detector labels to the evaluation labels."""
    aliases = {
        "EMAIL_ADDRESS": "EMAIL",
        "PHONE_NUMBER": "PHONE",
        "TELEPHONE": "PHONE",
        "MOBILE": "PHONE",
        "LANDLINE": "PHONE",
        "IP": "IP_ADDRESS",
        "IPADDRESS": "IP_ADDRESS",
        "CREDITCARD": "CREDIT_CARD",
        "CREDIT_CARD_NUMBER": "CREDIT_CARD",
        "DATE_OF_BIRTH": "DOB",
        "DATE": "DOB",
        "ORGANIZATION": "COMPANY",
        "ORG": "COMPANY",
    }
    return aliases.get(entity_type.upper(), entity_type.upper())


def clean_predictions(predictions, document_text):
    """Normalize, validate and deduplicate detector output."""
    result = []

    for p in predictions:
        try:
            start = int(p["start"])
            end = int(p["end"])
            text = str(p["text"])
            ptype = normalize_type(str(p["type"]))

            if start < 0 or end > len(document_text) or start >= end:
                continue

            # Ensure detector offsets point to the exact text.
            if document_text[start:end] != text:
                continue

            result.append({
                "text": text,
                "type": ptype,
                "start": start,
                "end": end,
            })
        except (KeyError, TypeError, ValueError):
            continue

    # Remove exact duplicates.
    unique = {}
    for p in result:
        key = (p["start"], p["end"], p["type"], p["text"])
        unique[key] = p

    return list(unique.values())


def exact_match(ground_truth, predictions):
    """Exact span + exact type matching."""
    pred_set = {
        (p["start"], p["end"], p["type"])
        for p in predictions
    }

    matched = set()
    tp = 0
    fn_entities = []

    for g in ground_truth:
        key = (g["start"], g["end"], g["type"])
        if key in pred_set:
            tp += 1
            matched.add(key)
        else:
            fn_entities.append(g)

    fp_entities = [
        p for p in predictions
        if (p["start"], p["end"], p["type"]) not in matched
    ]

    return tp, fp_entities, fn_entities


def metrics(tp, fp, fn):
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (
        2 * precision * recall / (precision + recall)
        if (precision + recall)
        else 0.0
    )
    return precision, recall, f1


def type_metrics(ground_truth, predictions):
    types = sorted(
        set(e["type"] for e in ground_truth)
        | set(p["type"] for p in predictions)
    )

    rows = []

    for t in types:
        g = [e for e in ground_truth if e["type"] == t]
        p = [e for e in predictions if e["type"] == t]

        gset = {(e["start"], e["end"], e["type"]) for e in g}
        pset = {(e["start"], e["end"], e["type"]) for e in p}

        tp = len(gset & pset)
        fp = len(pset - gset)
        fn = len(gset - pset)

        precision, recall, f1 = metrics(tp, fp, fn)

        rows.append({
            "type": t,
            "actual": len(g),
            "detected": len(p),
            "tp": tp,
            "fp": fp,
            "fn": fn,
            "precision": precision,
            "recall": recall,
            "f1": f1,
        })

    return rows


def character_level_metrics(ground_truth, predictions, document_length):
    """Calculate character-level precision/recall/F1.

    A character is positive when it belongs to a PII span.
    Overlapping spans are counted only once.
    """

    actual_mask = bytearray(document_length)
    pred_mask = bytearray(document_length)

    for e in ground_truth:
        start = max(0, min(document_length, e["start"]))
        end = max(0, min(document_length, e["end"]))
        for i in range(start, end):
            actual_mask[i] = 1

    for p in predictions:
        start = max(0, min(document_length, p["start"]))
        end = max(0, min(document_length, p["end"]))
        for i in range(start, end):
            pred_mask[i] = 1

    tp = fp = fn = tn = 0

    for a, p in zip(actual_mask, pred_mask):
        if a and p:
            tp += 1
        elif not a and p:
            fp += 1
        elif a and not p:
            fn += 1
        else:
            tn += 1

    precision, recall, f1 = metrics(tp, fp, fn)
    accuracy = (tp + tn) / document_length if document_length else 0.0

    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "accuracy": accuracy,
    }


def make_report(
    document_text,
    ground_truth,
    predictions,
    invalid_ground_truth,
    type_rows,
    char_metrics,
):
    tp, fp_entities, fn_entities = exact_match(ground_truth, predictions)
    precision, recall, f1 = metrics(tp, len(fp_entities), len(fn_entities))

    lines = [
        "# PII Redaction Evaluation Report",
        "",
        "## Dataset",
        f"- Input document: `{INPUT_FILE}`",
        f"- Document characters evaluated: **{len(document_text):,}**",
        f"- Valid ground-truth entities: **{len(ground_truth)}**",
        f"- Invalid ground-truth entries skipped: **{len(invalid_ground_truth)}**",
        f"- Detected entities: **{len(predictions)}**",
        "",
        "## Entity-level results",
        "",
        "| Metric | Value |",
        "|---|---:|",
        f"| True Positives | {tp} |",
        f"| False Positives | {len(fp_entities)} |",
        f"| False Negatives | {len(fn_entities)} |",
        f"| Precision | {precision:.2%} |",
        f"| Recall | {recall:.2%} |",
        f"| F1 Score | {f1:.2%} |",
        "",
        "> Entity-level metrics use exact span + exact PII type matching.",
        "",
        "## Character-level results",
        "",
        "| Metric | Value |",
        "|---|---:|",
        f"| TP characters | {char_metrics['tp']:,} |",
        f"| FP characters | {char_metrics['fp']:,} |",
        f"| FN characters | {char_metrics['fn']:,} |",
        f"| TN characters | {char_metrics['tn']:,} |",
        f"| Precision | {char_metrics['precision']:.2%} |",
        f"| Recall | {char_metrics['recall']:.2%} |",
        f"| F1 Score | {char_metrics['f1']:.2%} |",
        f"| Accuracy | {char_metrics['accuracy']:.2%} |",
        "",
        "## Results by PII type",
        "",
        "| Type | Actual | Detected | TP | FP | FN | Precision | Recall | F1 |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]

    for r in type_rows:
        lines.append(
            f"| {r['type']} | {r['actual']} | {r['detected']} | "
            f"{r['tp']} | {r['fp']} | {r['fn']} | "
            f"{r['precision']:.2%} | {r['recall']:.2%} | {r['f1']:.2%} |"
        )

    lines += [
        "",
        "## Notes",
        "",
        "- Predictions are generated by `pii_redactor.py` without spaCy.",
        "- Exact matching requires the predicted start, end and type to match the ground truth.",
        "- Character-level accuracy can be high when most document characters are non-PII; therefore entity-level precision, recall and F1 should be emphasized.",
        "",
    ]

    return "\n".join(lines)


def main():
    if not INPUT_FILE.exists():
        raise FileNotFoundError(
            f"Input document not found: {INPUT_FILE}\n"
            "Place the prospectus at input/Red Herring Prospectus.docx."
        )

    if not GROUND_TRUTH_FILE.exists():
        raise FileNotFoundError(
            f"Ground truth not found: {GROUND_TRUTH_FILE}"
        )

    print("Reading document...")
    document_text = extract_document_text(INPUT_FILE)
    print(f"Document length: {len(document_text):,} characters")

    print("Loading ground truth...")
    ground_truth_raw = load_ground_truth(GROUND_TRUTH_FILE)
    ground_truth, invalid = validate_ground_truth(
        ground_truth_raw, document_text
    )

    if invalid:
        print(
            f"WARNING: {len(invalid)} ground-truth entries have invalid "
            "offsets and were skipped."
        )

    print("Running PII detector...")
    predictions_raw = detect_pii(document_text)
    predictions = clean_predictions(predictions_raw, document_text)

    # Sort for stable reporting.
    predictions.sort(key=lambda x: (x["start"], x["end"], x["type"]))

    print("Calculating metrics...")
    tp, fp_entities, fn_entities = exact_match(
        ground_truth, predictions
    )

    precision, recall, f1 = metrics(
        tp, len(fp_entities), len(fn_entities)
    )

    type_rows = type_metrics(ground_truth, predictions)
    char_metrics = character_level_metrics(
        ground_truth, predictions, len(document_text)
    )

    report = make_report(
        document_text,
        ground_truth,
        predictions,
        invalid,
        type_rows,
        char_metrics,
    )

    REPORT_FILE.write_text(report, encoding="utf-8")

    print("\nFINAL RESULTS")
    print("=" * 60)
    print(f"True Positives : {tp}")
    print(f"False Positives: {len(fp_entities)}")
    print(f"False Negatives: {len(fn_entities)}")
    print(f"Precision      : {precision:.2%}")
    print(f"Recall         : {recall:.2%}")
    print(f"F1 Score       : {f1:.2%}")
    print(f"Character Acc. : {char_metrics['accuracy']:.2%}")

    print("\nBY TYPE")
    print("-" * 60)
    for r in type_rows:
        print(
            f"{r['type']:<12} "
            f"Actual {r['actual']:<4} "
            f"Detected {r['detected']:<4} "
            f"TP {r['tp']:<4} "
            f"FP {r['fp']:<4} "
            f"FN {r['fn']:<4} "
            f"P {r['precision']:.2%} "
            f"R {r['recall']:.2%} "
            f"F1 {r['f1']:.2%}"
        )

    print(f"\nEvaluation report saved to: {REPORT_FILE}")


if __name__ == "__main__":
    main()
