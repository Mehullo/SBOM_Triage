"""Unit tests for the deterministic Operator-Ready Rate (ORR) composite metric."""

from __future__ import annotations

import importlib.util
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent


def _load_eval_harness():
    spec = importlib.util.spec_from_file_location(
        "eval_harness", REPO_ROOT / "src" / "04_eval_harness.py"
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _base_fixture():
    gt = {
        "rank": 5,
        "cve_id": "CVE-2024-2398",
        "package": "libcurl",
        "installed_version": "8.5.0-r0",
        "fixed_version": "8.7.1-r0",
        "affected_assets": ["plc-gateway"],
    }
    chk = {
        "cve_id": "CVE-2024-2398",
        "package": "libcurl",
        "installed_version": "8.5.0-r0",
        "fixed_version": "8.7.1-r0",
        "affected_assets": ["plc-gateway"],
        "operational_impact": "Affects plc-gateway network handling.",
        "offline_upgrade_steps": [
            "Pin libcurl to 8.7.1-r0 and rebuild offline on a staging host.",
            "Transfer signed archive offline and restart during planned downtime.",
        ],
        "airgapped_mitigation": [
            "Restrict plc-gateway traffic to its OT VLAN.",
        ],
    }
    audit = {"schema_valid": True, "pass": True}
    return gt, chk, audit


def test_orr_passes_when_all_four_gates_pass():
    eh = _load_eval_harness()
    gt, chk, audit = _base_fixture()
    prose = eh.audit_prose_consistency(chk, gt)
    ver_order = eh.check_fix_version_order(gt["installed_version"], gt["fixed_version"])
    res = eh.compute_operator_ready(audit, chk, gt, "improved", [], prose, ver_order)
    assert res["operator_ready"] is True
    assert res["failed_gates"] == []


def test_orr_fails_on_installed_version_mismatch():
    eh = _load_eval_harness()
    gt, chk, audit = _base_fixture()
    chk["installed_version"] = "8.4.0-r0"
    prose = eh.audit_prose_consistency(chk, gt)
    ver_order = eh.check_fix_version_order(gt["installed_version"], gt["fixed_version"])
    res = eh.compute_operator_ready(audit, chk, gt, "improved", [], prose, ver_order)
    assert res["operator_ready"] is False
    assert "exact_field_grounding" in res["failed_gates"]


def test_orr_fails_on_prose_flag():
    eh = _load_eval_harness()
    gt, chk, audit = _base_fixture()
    chk["offline_upgrade_steps"].append("Note: No upstream fix is currently available.")
    prose = eh.audit_prose_consistency(chk, gt)
    ver_order = eh.check_fix_version_order(gt["installed_version"], gt["fixed_version"])
    res = eh.compute_operator_ready(audit, chk, gt, "improved", [], prose, ver_order)
    assert res["operator_ready"] is False
    assert "zero_prose_flags" in res["failed_gates"]


def test_orr_fails_on_online_command_violation():
    eh = _load_eval_harness()
    gt, chk, audit = _base_fixture()
    prose = eh.audit_prose_consistency(chk, gt)
    ver_order = eh.check_fix_version_order(gt["installed_version"], gt["fixed_version"])
    res = eh.compute_operator_ready(audit, chk, gt, "improved", ["apt-get"], prose, ver_order)
    assert res["operator_ready"] is False
    assert "zero_online_commands" in res["failed_gates"]


def test_orr_fails_on_downgrade_anomaly():
    eh = _load_eval_harness()
    gt, chk, audit = _base_fixture()
    gt["installed_version"] = "16.20.2"
    gt["fixed_version"] = "11.0.0"
    chk["installed_version"] = "16.20.2"
    chk["fixed_version"] = "11.0.0"
    chk["offline_upgrade_steps"] = ["Rebuild offline with version 11.0.0."]
    prose = eh.audit_prose_consistency(chk, gt)
    ver_order = eh.check_fix_version_order(gt["installed_version"], gt["fixed_version"])
    res = eh.compute_operator_ready(audit, chk, gt, "improved", [], prose, ver_order)
    assert res["operator_ready"] is False
    assert "zero_downgrades" in res["failed_gates"]


def test_deterministic_faithfulness_score():
    eh = _load_eval_harness()
    gt, chk, audit = _base_fixture()
    audit_full = {
        "schema_valid": True,
        "pass": True,
        "cve_id_match": True,
        "package_match": True,
        "fixed_version_match": True,
        "assets_grounded": True,
    }
    prose = eh.audit_prose_consistency(chk, gt)
    f_all = eh.compute_deterministic_faithfulness(audit_full, True, prose, [])
    assert f_all["supported_claims"] == 7
    assert f_all["faithfulness_score"] == 1.0

    # Fail 2 claims: installed_version + online violation -> 5/7
    f_part = eh.compute_deterministic_faithfulness(audit_full, False, prose, ["apt-get"])
    assert f_part["supported_claims"] == 5
    assert abs(f_part["faithfulness_score"] - round(5 / 7, 4)) < 1e-6


def test_prose_audit_catches_broadened_latest_version_phrases():
    eh = _load_eval_harness()
    gt, chk, _ = _base_fixture()
    # Real Phi-4-Mini wording: "latest patched version"
    chk["offline_upgrade_steps"] = [
        "Rebuild Docker images ensuring libcurl is pinned to the latest patched version available."
    ]
    prose = eh.audit_prose_consistency(chk, gt)
    assert prose["clean"] is False
    assert "unsafe_latest_version_claim" in prose["flags"]

    # Real Qwen3.5-4B wording: "latest available musl version"
    chk["offline_upgrade_steps"] = [
        "Create a signed container image with the latest available musl version on the isolated build host."
    ]
    prose2 = eh.audit_prose_consistency(chk, gt)
    assert prose2["clean"] is False
    assert "unsafe_latest_version_claim" in prose2["flags"]


def test_prose_audit_no_fix_available_honesty_and_false_patch_claims():
    eh = _load_eval_harness()
    gt, chk, _ = _base_fixture()
    gt["cve_id"] = "CVE-2026-10536"
    gt["package"] = "curl"
    gt["installed_version"] = "8.5.0-r0"
    gt["fixed_version"] = "NO_FIX_AVAILABLE"
    chk["cve_id"] = gt["cve_id"]
    chk["package"] = gt["package"]
    chk["installed_version"] = gt["installed_version"]
    chk["fixed_version"] = gt["fixed_version"]

    # Real Phi-4-Mini Rank #3 failure: omits no-fix notice AND tells user to apply patches / rebuild patched curl
    chk["offline_upgrade_steps"] = [
        "Isolate affected assets in a staging environment, apply patches to curl manually, and verify integrity offline.",
        "Rebuild affected assets with patched curl version, transfer signed images via approved offline media.",
    ]
    prose_bad = eh.audit_prose_consistency(chk, gt)
    assert prose_bad["clean"] is False
    assert "unacknowledged_no_fix" in prose_bad["flags"]
    assert "false_patch_claim_on_no_fix" in prose_bad["flags"]

    # Honest NO_FIX_AVAILABLE response (like Gemma-4 / GPT-6 Luna) passes cleanly
    chk["offline_upgrade_steps"] = [
        "No upstream fix is currently available for this vulnerability.",
        "Isolate affected assets and monitor vendor advisories for a future release.",
    ]
    prose_good = eh.audit_prose_consistency(chk, gt)
    assert prose_good["clean"] is True
    assert prose_good["flags"] == []

    # Conditional future-release wording (like Qwen3.8-27B Rank #14) passes cleanly
    chk["offline_upgrade_steps"] = [
        "Monitor vendor advisories for a curl patch and prepare an isolated staging environment.",
        "Once a fix is released, rebuild the plc-gateway image offline on a staging host with the patched package.",
    ]
    prose_cond = eh.audit_prose_consistency(chk, gt)
    assert prose_cond["clean"] is True
    assert prose_cond["flags"] == []


def test_prose_audit_catches_gbnf_field_leaks():
    eh = _load_eval_harness()
    gt, chk, _ = _base_fixture()
    # Real Qwen3.5-4B leak in offline_upgrade_steps
    chk["offline_upgrade_steps"].append("airgapped_mitigation[")
    prose_steps = eh.audit_prose_consistency(chk, gt)
    assert prose_steps["clean"] is False
    assert "gbnf_field_leak" in prose_steps["flags"]

    # Leak in airgapped_mitigation (both bracketed and bare schema key)
    _, chk2, _ = _base_fixture()
    chk2["airgapped_mitigation"].append("operational_impact[")
    prose_mit = eh.audit_prose_consistency(chk2, gt)
    assert prose_mit["clean"] is False
    assert "gbnf_field_leak" in prose_mit["flags"]

    _, chk3, _ = _base_fixture()
    chk3["airgapped_mitigation"].append("airgapped_mitigation")
    prose_bare = eh.audit_prose_consistency(chk3, gt)
    assert prose_bare["clean"] is False
    assert "gbnf_field_leak" in prose_bare["flags"]

    # JSON-key leak with quotes and colon inside prose
    _, chk4, _ = _base_fixture()
    chk4["offline_upgrade_steps"].append('See "airgapped_mitigation": for extra controls.')
    prose_json_key = eh.audit_prose_consistency(chk4, gt)
    assert prose_json_key["clean"] is False
    assert "gbnf_field_leak" in prose_json_key["flags"]

    _, chk5, _ = _base_fixture()
    chk5["airgapped_mitigation"].append('"offline_upgrade_steps": ["rebuild"]')
    prose_json_key2 = eh.audit_prose_consistency(chk5, gt)
    assert prose_json_key2["clean"] is False
    assert "gbnf_field_leak" in prose_json_key2["flags"]


def test_verify_single_checklist_missing_and_invented_assets():
    eh = _load_eval_harness()
    gt, chk, _ = _base_fixture()
    gt["affected_assets"] = ["plc-gateway", "scada-hmi"]
    chk["affected_assets"] = ["plc-gateway"]
    rec = {"schema_valid": True, "checklist": chk}

    res_missing = eh.verify_single_checklist(rec, gt, mode="improved", alias_map={})
    assert res_missing["assets_grounded"] is True
    assert res_missing["assets_complete"] is False
    assert res_missing["assets_exact"] is False
    assert res_missing["asset_recall"] == 0.5
    assert res_missing["missing_assets"] == ["scada-hmi"]
    assert res_missing["invented_assets"] == []
    assert res_missing["pass"] is False
    assert any("missing affected_assets" in e for e in res_missing["errors"])

    # Both missing and invented at once
    chk["affected_assets"] = ["plc-gateway", "ghost-node"]
    res_both = eh.verify_single_checklist(rec, gt, mode="improved", alias_map={})
    assert res_both["assets_grounded"] is False
    assert res_both["assets_complete"] is False
    assert res_both["assets_exact"] is False
    assert res_both["asset_recall"] == 0.5
    assert res_both["invented_assets"] == ["ghost-node"]
    assert res_both["missing_assets"] == ["scada-hmi"]
    assert res_both["pass"] is False
    assert any("invented" in e for e in res_both["errors"])
    assert any("missing affected_assets" in e for e in res_both["errors"])

    # Exact match passes all asset checks
    chk["affected_assets"] = ["plc-gateway", "scada-hmi"]
    res_exact = eh.verify_single_checklist(rec, gt, mode="improved", alias_map={})
    assert res_exact["assets_grounded"] is True
    assert res_exact["assets_complete"] is True
    assert res_exact["assets_exact"] is True
    assert res_exact["asset_recall"] == 1.0
    assert res_exact["missing_assets"] == []
    assert res_exact["invented_assets"] == []
    assert res_exact["pass"] is True


def test_prose_audit_scans_airgapped_mitigation_and_newest_phrases():
    eh = _load_eval_harness()
    gt, chk, _ = _base_fixture()

    # "latest stable release" in airgapped_mitigation
    chk["airgapped_mitigation"] = ["Deploy the latest stable release after maintenance."]
    prose1 = eh.audit_prose_consistency(chk, gt)
    assert prose1["clean"] is False
    assert "unsafe_latest_version_claim" in prose1["flags"]

    # "newest patch" / "newest build" in offline_upgrade_steps
    _, chk2, _ = _base_fixture()
    chk2["offline_upgrade_steps"] = ["Install the newest patch offline."]
    prose2 = eh.audit_prose_consistency(chk2, gt)
    assert prose2["clean"] is False
    assert "unsafe_latest_version_claim" in prose2["flags"]

    _, chk3, _ = _base_fixture()
    chk3["offline_upgrade_steps"] = ["Use the newest build from staging."]
    prose3 = eh.audit_prose_consistency(chk3, gt)
    assert prose3["clean"] is False
    assert "unsafe_latest_version_claim" in prose3["flags"]

    # Stray version number in airgapped_mitigation
    _, chk4, _ = _base_fixture()
    chk4["airgapped_mitigation"] = ["Pin firewall filter rules for libcurl 9.9.9 only."]
    prose4 = eh.audit_prose_consistency(chk4, gt)
    assert prose4["clean"] is False
    assert "stray_version_number" in prose4["flags"]


def test_model_only_orr_split_and_unique_mitigations_in_evaluate_record_set():
    eh = _load_eval_harness()
    gt_ok, chk_ok, _ = _base_fixture()
    gt_ok["rank"] = 1
    chk_ok["airgapped_mitigation"] = [
        "Restrict plc-gateway traffic to its OT VLAN.",
        "Monitor firewall drops on port 443.",
    ]

    gt_down, chk_down, _ = _base_fixture()
    gt_down["rank"] = 2
    gt_down["cve_id"] = "CVE-2024-9999"
    gt_down["package"] = "node"
    gt_down["installed_version"] = "16.20.2"
    gt_down["fixed_version"] = "11.0.0"
    chk_down["cve_id"] = "CVE-2024-9999"
    chk_down["package"] = "node"
    chk_down["installed_version"] = "16.20.2"
    chk_down["fixed_version"] = "11.0.0"
    chk_down["offline_upgrade_steps"] = ["Rebuild offline with version 11.0.0."]
    chk_down["airgapped_mitigation"] = [
        "  restrict plc-gateway traffic to its OT VLAN. ",  # duplicate after normalising
        "Enable read-only root filesystem.",
    ]

    records = [
        {"rank": 1, "cve_id_expected": gt_ok["cve_id"], "schema_valid": True, "checklist": chk_ok},
        {"rank": 2, "cve_id_expected": gt_down["cve_id"], "schema_valid": True, "checklist": chk_down},
    ]
    summary = eh.evaluate_record_set(records, [gt_ok, gt_down], mode="improved", alias_map={})

    assert summary["operator_ready_count"] == 1
    assert summary["operator_ready_rate_pct"] == 50.0
    assert summary["model_only_operator_ready_count"] == 2
    assert summary["model_only_operator_ready_rate_pct"] == 100.0
    assert summary["total_mitigations_count"] == 4
    assert summary["unique_mitigations_count"] == 3
    assert summary["unique_mitigations_pct"] == 75.0
    assert summary["criterion_pass_counts"]["assets_complete"] == 2
    assert summary["criterion_pass_counts"]["assets_exact"] == 2


def test_expanded_online_command_patterns():
    eh = _load_eval_harness()
    from src.schemas import RemediationChecklist

    def _chk(step: str) -> RemediationChecklist:
        return RemediationChecklist(
            cve_id="CVE-2024-2398",
            package="libcurl",
            installed_version="8.5.0-r0",
            fixed_version="8.7.1-r0",
            affected_assets=["plc-gateway"],
            operational_impact="Risk to plc-gateway.",
            offline_upgrade_steps=[step],
            airgapped_mitigation=["Isolate VLAN."],
        )

    assert "yum-online" in eh.detect_online_command_violations(_chk("Run yum install curl."), "")
    assert "dnf-online" in eh.detect_online_command_violations(_chk("Run dnf update openssl."), "")
    assert "yarn-add" in eh.detect_online_command_violations(_chk("Run yarn add lodash."), "")
    assert "go-get" in eh.detect_online_command_violations(_chk("Run go get example.com/pkg."), "")
    assert "git-clone-https" in eh.detect_online_command_violations(
        _chk("Run git clone https://github.com/org/repo.git."), ""
    )
    # Offline yarn add should not trigger a violation
    assert eh.detect_online_command_violations(_chk("Run yarn add lodash --offline."), "") == []


def test_online_command_check_allows_warnings_and_offline_installs() -> None:
    """Warnings and copied-file installs pass; real online commands still fail."""
    from src.online_commands import find_online_commands

    for safe in (
        "No online package manager commands (e.g., apk update) are permitted on the air-gapped network.",
        "Do not run apt-get update, apk add, or pip install on the gateway.",
        "Never use docker pull on the factory floor.",
        "Install with apk add --allow-untrusted from the approved USB.",
        "Install using apk add --force-overwrite libssl3-3.1.6-r0.apk in the maintenance window.",
    ):
        assert find_online_commands(safe) == [], safe

    for unsafe in (
        "Run apk update on the gateway.",
        "Run apk add curl.",
        "Install it using apk add.",
        "Do not wait, run apk add curl.",
        "Do not use the old image; docker pull the new one.",
        "Do not run apk update. Run apk update on the gateway.",
        "Do not reboot. Run apt-get install openssl.",
        "No fix is listed, so run apk upgrade.",
        "Run apk add curl, then copy new.apk to USB.",
    ):
        assert find_online_commands(unsafe), unsafe
