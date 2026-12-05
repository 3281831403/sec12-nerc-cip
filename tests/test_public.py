"""Public smoke tests for NERC CIP violation review."""

from __future__ import annotations

import pytest

from nerccip import (
    DEFAULT_POLICY,
    STAGES,
    classify_violations,
    evaluate_violations,
    judge,
    load_register,
    normalize_requirement,
    profile,
    run_cip_review,
)

REQ = "cip.007.6.r1.p1.1"
INVENTORY = {
    "bes-1": {"impact": "high", "requirements": [REQ]},
    "bes-2": {"impact": "low", "requirements": [REQ, "cip.010.1.r1"]},
}


def violation(vid="vio-1", asset="bes-1", requirement=REQ, severity="major", discovered=100):
    return {
        "id": vid,
        "asset": asset,
        "requirement": requirement,
        "severity": severity,
        "discovered": discovered,
    }


def mitigation(mid="mit-1", violation_id="vio-1", submitted=120):
    return {"id": mid, "violation": violation_id, "submitted": submitted}


def register(violations=None, mitigations=None):
    return {
        "id": "vr-1",
        "violations": [violation()] if violations is None else list(violations),
        "mitigations": [mitigation()] if mitigations is None else list(mitigations),
    }


def classified(document, inventory=INVENTORY):
    return classify_violations(load_register(document), inventory)


def evaluated(document, now=200, inventory=INVENTORY):
    return evaluate_violations(classified(document, inventory), now)


def test_profile_and_requirement_folding():
    front = profile()
    assert front["policy"] == DEFAULT_POLICY and front["strict"] is True
    assert front["stages"] == list(STAGES)
    assert front["days"] == {"critical": 30, "major": 60, "minor": 120}
    assert front["impacts"] == ["high", "medium", "low"]
    assert profile("mitigated")["strict"] is False
    assert normalize_requirement("CIP-007-6 R1 P1.1") == REQ
    assert normalize_requirement("  cip_007.6 r1/p1-1 ") == REQ
    assert normalize_requirement("CIP--007-6 R1 P1.1") == REQ
    with pytest.raises(ValueError):
        normalize_requirement("cip 7.6 $")
    with pytest.raises(ValueError):
        profile("gentle")


def test_parsing_refuses_repeated_entries():
    shared_id = register(
        violations=[violation(vid="vio-1"), violation(vid="vio-1", requirement="cip.010.1.r1")],
        mitigations=[],
    )
    with pytest.raises(ValueError):
        load_register(shared_id)
    same_day = register(
        violations=[violation(vid="vio-1"), violation(vid="vio-2")], mitigations=[]
    )
    with pytest.raises(ValueError):
        load_register(same_day)
    two_mitigations = register(
        mitigations=[mitigation(), mitigation(mid="mit-2", submitted=140)]
    )
    with pytest.raises(ValueError):
        load_register(two_mitigations)
    assert load_register(register())["stages"] == ["parse"]


def test_classification_refuses_inapplicable_and_weak_severity():
    elsewhere = register(violations=[violation(requirement="cip.010.1.r1")], mitigations=[])
    with pytest.raises(ValueError):
        classified(elsewhere)
    too_weak = register(violations=[violation(severity="minor")], mitigations=[])
    with pytest.raises(ValueError):
        classified(too_weak)
    acceptable = register(violations=[violation(severity="critical")], mitigations=[])
    assert classified(acceptable)["state"] == "classified"


def test_mitigation_clock_boundary():
    on_time = evaluated(register(), now=160)
    assert on_time["violations"]["vio-1"]["status"] == "mitigated"
    assert judge(on_time)["verdict"] == "pass"
    late = evaluated(register(mitigations=[mitigation(submitted=161)]), now=200)
    assert late["violations"]["vio-1"]["status"] == "overdue"
    assert judge(late)["verdict"] == "fail"
    assert late["violations"]["vio-1"]["due"] == 160


def test_policy_gate_for_low_impact_and_overdue():
    open_low = register(violations=[violation(asset="bes-2", severity="minor")], mitigations=[])
    strict = run_cip_review(INVENTORY, open_low, 200)
    assert strict["verdict"] == "fail"
    assert strict["counts"]["blocking"] == ["vio-1"]
    lenient = run_cip_review(INVENTORY, open_low, 200, "mitigated")
    assert lenient["verdict"] == "pass"
    slow_low = register(
        violations=[violation(asset="bes-2", severity="minor")],
        mitigations=[mitigation(submitted=400)],
    )
    assert run_cip_review(INVENTORY, slow_low, 400)["verdict"] == "fail"
    assert run_cip_review(INVENTORY, slow_low, 400, "mitigated")["verdict"] == "fail"