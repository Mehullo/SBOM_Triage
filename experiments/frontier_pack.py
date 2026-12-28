"""Build and score the frontier-model GraphRAG comparison. No network calls.

  python experiments/frontier_pack.py build
  python experiments/frontier_pack.py score NAME reply.txt [more_replies.txt]

Prompts and subgraphs come straight from `src/03_graphrag_slm.py`, and scoring
from `src/04_eval_harness.py`, so frontier models face the same test as local ones.
The one difference: alerts are sent in two chats, not one call per alert.
"""

import importlib.util
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "outputs" / "frontier"
sys.path.insert(0, str(ROOT))


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "src" / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def inputs():
    rag = load("03_graphrag_slm")
    risks = rag.load_top_risks(ROOT / "outputs" / "prioritized_risks.json", limit=15)
    assets = rag.load_asset_profiles(ROOT / "data" / "asset_profiles.json")
    return rag, risks, {r["rank"]: rag.serialize_2hop_subgraph(r, assets) for r in risks}


def build():
    rag, risks, blocks = inputs()
    OUT.mkdir(parents=True, exist_ok=True)
    for variant in ("fix", "no_fix"):
        group = [r for r in risks if rag.resolve_fix_routing(r)[2] == variant]
        text = "\n\n".join(
            [
                rag.resolve_fix_routing(group[0])[1],
                f"Below are {len(group)} separate alerts. Treat each one on its own. "
                f"Return ONLY a JSON array of {len(group)} objects, one per alert, in the order given.",
                *[f"--- ALERT ---\n{blocks[r['rank']]}" for r in group],
            ]
        )
        path = OUT / f"chat_{variant}.txt"
        path.write_text(text + "\n", encoding="utf-8")
        print(f"{path.relative_to(ROOT)}: {len(group)} alerts, ranks {[r['rank'] for r in group]}")

    # What a ChatGPT user with web search gets: CVE and package only, no private graph.
    harness = load("04_eval_harness")
    text = "\n\n".join(
        [
            harness.NOGRAPH_SYSTEM_PROMPT,
            f"Below are {len(risks)} separate alerts. Treat each one on its own. "
            f"Return ONLY a JSON array of {len(risks)} objects, one per alert, in the order given. Search the web for each alert. Where you cannot know a value, "
            'write "UNKNOWN" (or [] for affected_assets) and still give your best advice.',
            *[f"--- ALERT ---\n{harness.build_nograph_prompt(r)}" for r in risks],
        ]
    )
    (OUT / "chat_web_nograph.txt").write_text(text + "\n", encoding="utf-8")
    print(f"outputs/frontier/chat_web_nograph.txt: {len(risks)} alerts")


def parse_reply(path):
    text = Path(path).read_text(encoding="utf-8-sig")
    return json.loads(text[text.index("[") : text.rindex("]") + 1])


def score(name, paths):
    rag, risks, blocks = inputs()
    harness = load("04_eval_harness")
    replies = {}
    for path in paths:
        for item in filter(lambda x: isinstance(x, dict), parse_reply(path)):  # a refusal answers nothing
            replies[(item.get("cve_id"), item.get("package"))] = item

    records = []
    for r in risks:
        item = replies.get((r["cve_id"], r["package"]))  # a missing or renamed alert fails
        try:
            rag.RemediationChecklist.model_validate(item)
            valid = True
        except ValueError:
            valid = False
        records.append(
            {
                "rank": r["rank"],
                "cve_id_expected": r["cve_id"],
                "package_expected": r["package"],
                "schema_valid": valid,
                "checklist": item,
                "raw_output": json.dumps(item),
                "online_command_violations": None,
                "context_block": blocks[r["rank"]],
            }
        )

    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / f"checklists_{name}.jsonl").write_text(
        "".join(json.dumps(rec) + "\n" for rec in records), encoding="utf-8"
    )
    metrics = harness.evaluate_record_set(
        records=records,
        risks=risks,
        mode="improved",
        alias_map=harness.build_asset_alias_map(ROOT / "data" / "asset_profiles.json"),
    )
    (OUT / f"summary_{name}.json").write_text(json.dumps(metrics, indent=2), encoding="utf-8")
    print(f"{name}: answered {sum(1 for rec in records if rec['checklist'])}/15")
    print(f"all 4 checks: {metrics['operator_ready_count']}/15")
    print(f"gates: {metrics['operator_ready_gate_pass_counts']}")
    print(f"faithfulness: {metrics['mean_deterministic_faithfulness']}")


if __name__ == "__main__":
    if sys.argv[1:] == ["build"]:
        build()
    elif len(sys.argv) > 3 and sys.argv[1] == "score":
        score(sys.argv[2], sys.argv[3:])
    else:
        sys.exit(__doc__)
