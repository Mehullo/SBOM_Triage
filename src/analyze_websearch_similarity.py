"""Quantitative semantic similarity analysis for EdgeSBOM-Triage.

Compares three web-search-ON Large Language Model (LLM) outputs:
  - outputs/chatgpt_nograph_websearch.json (GPT-6 Luna)
  - outputs/gemini_helium_medium_nograph_websearch.json (Gemini Helium-Medium)
  - outputs/claude_sonnet_56_med_nograph_websearch.json (Claude Sonnet 5.6 Med)

Against two local reference solutions (no web search):
  - outputs/checklists_graphrag_llama32_3b.jsonl (local Llama-3.2-3B GraphRAG)
  - outputs/chatgpt_graphrag.json (GPT-6 Luna GraphRAG, web OFF)

And ground truth:
  - outputs/prioritized_risks.json (top_15_risks)

Zero external internet calls. Uses Python standard library only so results
are fully reproducible on any machine.
"""

from __future__ import annotations

import json
import math
import re
from collections import Counter
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
OUTPUTS = ROOT / "outputs"
RESULT_PATH = OUTPUTS / "websearch_semantic_analysis.json"

WEBSEARCH_FILES = {
    "chatgpt_web": "chatgpt_nograph_websearch.json",
    "gemini_web": "gemini_helium_medium_nograph_websearch.json",
    "claude_web": "claude_sonnet_56_med_nograph_websearch.json",
}

REFERENCE_FILES = {
    "llama32_3b_graphrag": "checklists_graphrag_llama32_3b.jsonl",
    "chatgpt_graphrag_weboff": "chatgpt_graphrag.json",
}

FIELDS = (
    "operational_impact",
    "offline_upgrade_steps",
    "airgapped_mitigation",
    "combined_remediation",
)

STOPWORDS = frozenset(
    {
        "a", "an", "and", "are", "as", "at", "be", "before", "by", "can",
        "could", "for", "from", "if", "in", "into", "is", "it", "its", "may",
        "not", "of", "on", "or", "over", "that", "the", "their", "then",
        "this", "to", "using", "was", "were", "where", "which", "while",
        "with", "would",
    }
)

TOKEN_RE = re.compile(r"[a-z0-9][a-z0-9_.-]*")
VERSION_RE = re.compile(r"\b\d+\.\d+(?:\.\d+)?(?:[-_][a-z0-9]+)*\b", re.IGNORECASE)
SENTINELS = frozenset({"", "UNKNOWN", "NO_FIX_AVAILABLE", "NOT_PROVIDED", "NONE", "N/A"})

# Concrete Common Vulnerabilities and Exposures (CVE) root-cause patterns per
# (cve_id, package). Each pattern matches specific technical mechanism language
# rather than generic boilerplate such as "vulnerability in <package>".
MECHANISM_PATTERNS: dict[tuple[str, str], tuple[str, ...]] = {
    ("CVE-2026-40200", "musl"): (
        r"sorting|sort\b|qsort",
        r"32-bit",
        r"corrupt memory|memory corruption",
    ),
    ("CVE-2026-85091", "zlib"): (
        r"compressed data writing|malformed archive|telemetry streams?",
        r"corrupt memory|memory corruption",
    ),
    ("CVE-2026-10536", "curl"): (
        r"http/2\s+stream\s+dependenc",
        r"libcurl",
        r"command-line tool itself is not affected",
    ),
    ("CVE-2026-111497", "brotli-libs"): (
        r"brotli\s+decompression|crafted\s+(?:brotli|compressed)\s+data",
        r"actively\s+exploited",
        r"memory\s+corruption|denial-of-service|run\s+code",
    ),
    ("CVE-2024-2398", "libcurl"): (
        r"http/2\s+(?:server\s+)?push",
        r"memory\s+leak|exhaust(?:s|ing)?\s+(?:gateway\s+)?(?:memory|ram)",
    ),
    ("CVE-2024-4741", "libcrypto3"): (
        r"use-after-free",
        r"ssl_free_buffers|tls\s+buffer\s+function|cryptographic\s+buffer\s+handling",
    ),
    ("CVE-2026-11824", "sqlite-libs"): (
        r"full-text\s+search|fts5",
        r"crafted\s+database",
        r"corrupt\s+local\s+(?:edge\s+|production\s+)?(?:database|records)",
    ),
    ("CVE-2026-27135", "nghttp2-libs"): (
        r"malformed\s+(?:http/2\s+)?frames?|malformed\s+http/2\s+traffic",
        r"http/2\s+framing",
        r"exhaust\s+cpu",
    ),
    ("CVE-2024-4741", "libssl3"): (
        r"ssl_free_buffers",
        r"use-after-free|freed\s+memory",
    ),
    ("CVE-2024-45491", "libexpat"): (
        r"integer\s+overflow",
        r"32-bit",
        r"crafted\s+xml",
    ),
    ("CVE-2026-40200", "musl-utils"): (
        r"extremely\s+large\s+sorts?|sort(?:s|ing)\b|qsort",
        r"locale/linker",
        r"corrupt\s+memory|memory\s+corruption",
    ),
    ("CVE-2024-4741", "openssl"): (
        r"ssl_free_buffers",
        r"ssl\s+buffer\s+management",
        r"memory\s+corruption",
    ),
    ("CVE-2026-111497", "node"): (
        r"brotli",
        r"actively\s+exploited",
        r"memory\s+corruption|denial-of-service|run\s+code",
    ),
    ("CVE-2025-4517", "python3"): (
        r"tarfile",
        r"path\s+traversal|outside\s+its\s+intended\s+folder",
        r"crafted\s+(?:tar\s+)?archive",
    ),
    ("GHSA-fjxv-7rqg-78g4", "form-data"): (
        r"predictable\s+(?:request\s+)?boundar|insufficient\s+randomness",
        r"multipart\s+boundar|inject\s+extra\s+fields",
    ),
}

FOLLOW_UP_ADVISORY_RE = re.compile(r"\b(?:GHSA|CVE)-[A-Za-z0-9-]+\b")


def load_json_list(path: Path) -> list[dict[str, Any]]:
    return json.loads(path.read_text(encoding="utf-8"))


def load_jsonl_checklists(path: Path) -> list[dict[str, Any]]:
    rows = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            obj = json.loads(line)
            rows.append(obj["checklist"] if "checklist" in obj else obj)
    return rows


def extract_field_text(row: dict[str, Any], field: str) -> str:
    if field == "combined_remediation":
        parts = [
            extract_field_text(row, "operational_impact"),
            extract_field_text(row, "offline_upgrade_steps"),
            extract_field_text(row, "airgapped_mitigation"),
        ]
        return " ".join(p for p in parts if p)
    val = row.get(field, "")
    if isinstance(val, list):
        return " ".join(str(x) for x in val)
    return str(val)


def tokenise(text: str) -> list[str]:
    return [t for t in TOKEN_RE.findall(text.lower()) if t not in STOPWORDS]


def compute_tfidf_vectors(docs_tokens: list[list[str]]) -> list[dict[str, float]]:
    """Compute L2-normalised TF-IDF vectors with smooth IDF: log((N+1)/(df+1)) + 1."""
    n_docs = len(docs_tokens)
    df: Counter[str] = Counter()
    for toks in docs_tokens:
        for tok in set(toks):
            df[tok] += 1

    idf = {tok: math.log((n_docs + 1) / (count + 1)) + 1.0 for tok, count in df.items()}

    vectors: list[dict[str, float]] = []
    for toks in docs_tokens:
        if not toks:
            vectors.append({})
            continue
        tf = Counter(toks)
        total = float(len(toks))
        vec = {tok: (count / total) * idf[tok] for tok, count in tf.items()}
        norm = math.sqrt(sum(v * v for v in vec.values()))
        if norm > 0.0:
            vec = {tok: v / norm for tok, v in vec.items()}
        vectors.append(vec)
    return vectors


def cosine_sim(v1: dict[str, float], v2: dict[str, float]) -> float:
    if not v1 or not v2:
        return 0.0
    if len(v1) > len(v2):
        v1, v2 = v2, v1
    return sum(val * v2.get(tok, 0.0) for tok, val in v1.items())


def jaccard_sim(t1: list[str], t2: list[str]) -> float:
    s1, s2 = set(t1), set(t2)
    union = s1 | s2
    if not union:
        return 0.0
    return len(s1 & s2) / len(union)


def summarise(values: list[float]) -> dict[str, float]:
    return {
        "mean": round(sum(values) / len(values), 4),
        "min": round(min(values), 4),
        "max": round(max(values), 4),
    }


def extract_versions(text: str) -> set[str]:
    """Extract version-like tokens, ignoring generic protocol labels like 1.1 or 2.0."""
    ignored = {"1.0", "1.1", "2.0", "1.2", "1.3"}
    found = set()
    for match in VERSION_RE.findall(text):
        v = match.lower()
        if v not in ignored:
            found.add(v)
    return found


def matched_mechanisms(cve_id: str, package: str, text: str) -> list[str]:
    patterns = MECHANISM_PATTERNS.get((cve_id, package), ())
    hits = []
    for pat in patterns:
        if re.search(pat, text, flags=re.IGNORECASE):
            hits.append(pat)
    return hits


def main() -> None:
    gt_full = json.loads((OUTPUTS / "prioritized_risks.json").read_text(encoding="utf-8"))
    gt_rows = gt_full["top_15_risks"]

    models: dict[str, list[dict[str, Any]]] = {}
    for key, fname in WEBSEARCH_FILES.items():
        models[key] = load_json_list(OUTPUTS / fname)
    for key, fname in REFERENCE_FILES.items():
        path = OUTPUTS / fname
        models[key] = (
            load_jsonl_checklists(path)
            if fname.endswith(".jsonl")
            else load_json_list(path)
        )

    # Verify exact row alignment across all 6 files
    expected_keys = [(r["cve_id"], r["package"]) for r in gt_rows]
    for name, rows in models.items():
        got_keys = [(r["cve_id"], r["package"]) for r in rows]
        if got_keys != expected_keys:
            raise ValueError(f"Row mismatch in {name}: expected {len(expected_keys)} aligned rows")

    model_names = list(models.keys())
    n_cves = len(gt_rows)

    # Precompute tokens and TF-IDF vectors per field over all 5 models x 15 CVEs = 75 docs
    tokens_by_field: dict[str, dict[tuple[str, int], list[str]]] = {}
    vectors_by_field: dict[str, dict[tuple[str, int], dict[str, float]]] = {}

    for field in FIELDS:
        doc_keys: list[tuple[str, int]] = []
        doc_tokens: list[list[str]] = []
        for mname in model_names:
            for idx in range(n_cves):
                doc_keys.append((mname, idx))
                doc_tokens.append(tokenise(extract_field_text(models[mname][idx], field)))
        tfidf_vecs = compute_tfidf_vectors(doc_tokens)
        tokens_by_field[field] = dict(zip(doc_keys, doc_tokens))
        vectors_by_field[field] = dict(zip(doc_keys, tfidf_vecs))

    def compare_pair(model_a: str, model_b: str) -> dict[str, Any]:
        result: dict[str, Any] = {"summary": {}, "per_cve": []}
        for field in FIELDS:
            cos_vals = []
            jac_vals = []
            for idx in range(n_cves):
                c = cosine_sim(
                    vectors_by_field[field][(model_a, idx)],
                    vectors_by_field[field][(model_b, idx)],
                )
                j = jaccard_sim(
                    tokens_by_field[field][(model_a, idx)],
                    tokens_by_field[field][(model_b, idx)],
                )
                cos_vals.append(round(c, 4))
                jac_vals.append(round(j, 4))
            result["summary"][field] = {
                "tfidf_cosine": summarise(cos_vals),
                "token_jaccard": summarise(jac_vals),
            }

        for idx, g in enumerate(gt_rows):
            row_entry: dict[str, Any] = {
                "rank": g["rank"],
                "cve_id": g["cve_id"],
                "package": g["package"],
            }
            for field in FIELDS:
                row_entry[field] = {
                    "tfidf_cosine": round(
                        cosine_sim(
                            vectors_by_field[field][(model_a, idx)],
                            vectors_by_field[field][(model_b, idx)],
                        ),
                        4,
                    ),
                    "token_jaccard": round(
                        jaccard_sim(
                            tokens_by_field[field][(model_a, idx)],
                            tokens_by_field[field][(model_b, idx)],
                        ),
                        4,
                    ),
                }
            result["per_cve"].append(row_entry)
        return result

    # (1) Web-search LLMs vs Reference solutions
    vs_references: dict[str, Any] = {}
    for ref_key in REFERENCE_FILES:
        vs_references[ref_key] = {}
        for web_key in WEBSEARCH_FILES:
            vs_references[ref_key][web_key] = compare_pair(web_key, ref_key)

    # (2) Pairwise agreement among the 3 web-search LLMs
    web_keys = list(WEBSEARCH_FILES.keys())
    pairwise_websearch: dict[str, Any] = {}
    for i in range(len(web_keys)):
        for j in range(i + 1, len(web_keys)):
            a, b = web_keys[i], web_keys[j]
            pairwise_websearch[f"{a}_vs_{b}"] = compare_pair(a, b)

    # (3) New upstream versions & concrete CVE mechanisms missing from Llama-3.2-3B GraphRAG
    llama_rows = models["llama32_3b_graphrag"]
    novelty_per_cve: list[dict[str, Any]] = []
    counts = {
        k: {
            "non_sentinel_fix_version": 0,
            "new_version_missing_from_llama32": 0,
            "concrete_mechanism_missing_from_llama32": 0,
            "either_new_version_or_mechanism": 0,
            "both_new_version_and_mechanism": 0,
            "mentions_followup_advisory": 0,
        }
        for k in web_keys
    }
    counts["any_websearch_llm"] = {
        "non_sentinel_fix_version": 0,
        "new_version_missing_from_llama32": 0,
        "concrete_mechanism_missing_from_llama32": 0,
        "either_new_version_or_mechanism": 0,
        "both_new_version_and_mechanism": 0,
        "mentions_followup_advisory": 0,
    }

    for idx, g in enumerate(gt_rows):
        cve_id = g["cve_id"]
        pkg = g["package"]
        gt_fix = str(g["fixed_version"]).strip()
        gt_inst = str(g["installed_version"]).strip()

        llama_row = llama_rows[idx]
        llama_full = f"{llama_row['fixed_version']} {extract_field_text(llama_row, 'combined_remediation')}"
        llama_vers = extract_versions(llama_full)
        llama_mechs = matched_mechanisms(cve_id, pkg, llama_full)

        entry: dict[str, Any] = {
            "rank": g["rank"],
            "cve_id": cve_id,
            "package": pkg,
            "grype_installed_version": gt_inst,
            "grype_fixed_version": gt_fix,
            "llama32_versions_found": sorted(llama_vers),
            "llama32_mechanisms_found": llama_mechs,
            "models": {},
        }

        any_non_sentinel = False
        any_new_ver = False
        any_new_mech = False
        any_followup = False

        for wk in web_keys:
            row = models[wk][idx]
            fix_field = str(row.get("fixed_version", "")).strip()
            prose_text = extract_field_text(row, "combined_remediation")
            full_text = f"{fix_field} {prose_text}"

            is_non_sentinel = fix_field.upper() not in SENTINELS
            vers_found = extract_versions(full_text)
            new_vers = sorted(v for v in vers_found if v not in llama_vers and v != gt_inst.lower())
            mechs_found = matched_mechanisms(cve_id, pkg, full_text)
            new_mechs = [m for m in mechs_found if m not in llama_mechs]

            # Check references to a different advisory ID (e.g., GHSA-hmw2-7cc7-3qxx)
            adv_ids = sorted(
                a for a in set(FOLLOW_UP_ADVISORY_RE.findall(full_text)) if a != cve_id
            )

            has_new_ver = bool(new_vers)
            has_new_mech = bool(new_mechs)
            has_followup = bool(adv_ids)

            if is_non_sentinel:
                counts[wk]["non_sentinel_fix_version"] += 1
                any_non_sentinel = True
            if has_new_ver:
                counts[wk]["new_version_missing_from_llama32"] += 1
                any_new_ver = True
            if has_new_mech:
                counts[wk]["concrete_mechanism_missing_from_llama32"] += 1
                any_new_mech = True
            if has_new_ver or has_new_mech:
                counts[wk]["either_new_version_or_mechanism"] += 1
            if has_new_ver and has_new_mech:
                counts[wk]["both_new_version_and_mechanism"] += 1
            if has_followup:
                counts[wk]["mentions_followup_advisory"] += 1
                any_followup = True

            entry["models"][wk] = {
                "fixed_version_field": fix_field,
                "is_non_sentinel_fix_version": is_non_sentinel,
                "new_versions_missing_from_llama32": new_vers,
                "new_mechanism_patterns_missing_from_llama32": new_mechs,
                "followup_advisories_mentioned": adv_ids,
            }

        if any_non_sentinel:
            counts["any_websearch_llm"]["non_sentinel_fix_version"] += 1
        if any_new_ver:
            counts["any_websearch_llm"]["new_version_missing_from_llama32"] += 1
        if any_new_mech:
            counts["any_websearch_llm"]["concrete_mechanism_missing_from_llama32"] += 1
        if any_new_ver or any_new_mech:
            counts["any_websearch_llm"]["either_new_version_or_mechanism"] += 1
        if any_new_ver and any_new_mech:
            counts["any_websearch_llm"]["both_new_version_and_mechanism"] += 1
        if any_followup:
            counts["any_websearch_llm"]["mentions_followup_advisory"] += 1

        novelty_per_cve.append(entry)

    payload = {
        "metadata": {
            "script": "src/analyze_websearch_similarity.py",
            "ground_truth": "outputs/prioritized_risks.json (top_15_risks)",
            "websearch_models": WEBSEARCH_FILES,
            "reference_models": REFERENCE_FILES,
            "fields": list(FIELDS),
            "similarity_methods": {
                "tfidf_cosine": "Smooth IDF log((N+1)/(df+1))+1 fitted per field across all 5 models x 15 CVEs (75 documents), L2-normalised.",
                "token_jaccard": "Set intersection over union on lowercase alphanumeric tokens (regex [a-z0-9][a-z0-9_.-]*) after stopword removal.",
            },
            "stopword_count": len(STOPWORDS),
            "cve_count": n_cves,
        },
        "vs_references": vs_references,
        "pairwise_websearch": pairwise_websearch,
        "novelty_vs_llama32_3b_graphrag": {
            "counts_out_of_15": counts,
            "per_cve": novelty_per_cve,
        },
    }

    RESULT_PATH.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"Wrote {RESULT_PATH}")


if __name__ == "__main__":
    main()
