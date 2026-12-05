"""NERC CIP violation register: classification, mitigation clocks and verdicts."""

from __future__ import annotations

ERROR = "invalid violation register"
STAGES = ("parse", "classify", "evaluate", "policy", "report")
POLICIES = ("strict", "mitigated")
DEFAULT_POLICY = "strict"
IMPACTS = ("high", "medium", "low")
IMPACT_RANK = {"high": 3, "medium": 2, "low": 1}
SEVERITIES = ("critical", "major", "minor")
SEVERITY_RANK = {"critical": 3, "major": 2, "minor": 1}
FLOOR = {"high": "major", "medium": "minor", "low": "minor"}
DAYS = {"critical": 30, "major": 60, "minor": 120}
MAX_ASSETS = 8
MAX_VIOLATIONS = 16
MAX_MITIGATIONS = 16
MAX_LABEL = 32
MAX_REQUIREMENT = 32
MAX_DAY = 1000000
SEPARATORS = " ()/._-"


def _base(state, stage):
    state = dict(state)
    state["stage"] = stage
    state["stages"] = list(STAGES[: STAGES.index(stage) + 1])
    return state


def _reject(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "verdict": "undetermined",
        "violations": {},
        "counts": {"violations": 0, "blocking": []},
    }


def _text(value, limit):
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(ERROR)
    if not 1 <= len(value) <= limit:
        raise ValueError(ERROR)
    if any(char.isspace() for char in value):
        raise ValueError(ERROR)
    return value


def _stamp(value):
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(ERROR)
    if not 0 <= value <= MAX_DAY:
        raise ValueError(ERROR)
    return value


def profile(policy=DEFAULT_POLICY):
    """Report the register budget and the clock each severity carries."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    return {
        "policy": policy,
        "impacts": list(IMPACTS),
        "severities": list(SEVERITIES),
        "days": dict(DAYS),
        "max_assets": MAX_ASSETS,
        "max_violations": MAX_VIOLATIONS,
        "strict": policy == "strict",
        "stages": list(STAGES),
    }


def normalize_requirement(value):
    """Fold one CIP requirement identifier into the dotted lowercase form."""
    if not isinstance(value, str):
        raise ValueError(ERROR)
    text = value.strip()
    out = []
    for char in text:
        if char.isascii() and char.isalnum():
            out.append(char.lower())
        elif char in SEPARATORS:
            if out and out[-1] != ".":
                out.append(".")
        else:
            raise ValueError(ERROR)
    folded = "".join(out).strip(".")
    if not 1 <= len(folded) <= MAX_REQUIREMENT:
        raise ValueError(ERROR)
    return folded


def load_register(document):
    """Parse one violation register and index its mitigations."""
    if not isinstance(document, dict):
        raise ValueError(ERROR)
    if set(document) != {"id", "violations", "mitigations"}:
        raise ValueError(ERROR)
    ident = _text(document["id"], MAX_LABEL)
    violations_in = document["violations"]
    mitigations_in = document["mitigations"]
    if not isinstance(violations_in, list) or not 1 <= len(violations_in) <= MAX_VIOLATIONS:
        raise ValueError(ERROR)
    if not isinstance(mitigations_in, list) or not 0 <= len(mitigations_in) <= MAX_MITIGATIONS:
        raise ValueError(ERROR)
    violations = []
    signatures = set()
    seen_ids = set()
    for item in violations_in:
        if not isinstance(item, dict) or set(item) != {
            "id",
            "asset",
            "requirement",
            "severity",
            "discovered",
        }:
            raise ValueError(ERROR)
        vid = _text(item["id"], MAX_LABEL)
        if not vid.startswith("vio-") or not vid[4:].isdigit():
            raise ValueError(ERROR)
        if vid in seen_ids:
            raise ValueError(ERROR)
        seen_ids.add(vid)
        asset = _text(item["asset"], MAX_LABEL)
        if not asset.startswith("bes-") or not asset[4:].isdigit():
            raise ValueError(ERROR)
        severity = item["severity"]
        if severity not in SEVERITIES:
            raise ValueError(ERROR)
        requirement = normalize_requirement(item["requirement"])
        discovered = _stamp(item["discovered"])
        signature = (asset, requirement, discovered)
        if signature in signatures:
            raise ValueError(ERROR)
        signatures.add(signature)
        violations.append(
            {
                "id": vid,
                "asset": asset,
                "requirement": requirement,
                "severity": severity,
                "discovered": discovered,
            }
        )
    mitigations = {}
    for item in mitigations_in:
        if not isinstance(item, dict) or set(item) != {"id", "violation", "submitted"}:
            raise ValueError(ERROR)
        mid = _text(item["id"], MAX_LABEL)
        if not mid.startswith("mit-") or not mid[4:].isdigit():
            raise ValueError(ERROR)
        vid = _text(item["violation"], MAX_LABEL)
        if not vid.startswith("vio-") or not vid[4:].isdigit():
            raise ValueError(ERROR)
        if mid in {record["id"] for record in mitigations.values()}:
            raise ValueError(ERROR)
        if vid in mitigations:
            raise ValueError(ERROR)
        mitigations[vid] = {"id": mid, "submitted": _stamp(item["submitted"])}
    state = {
        "state": "parsed",
        "id": ident,
        "violations": violations,
        "mitigations": mitigations,
    }
    return _base(state, "parse")


def classify_violations(parsed, inventory):
    """Bind violations to assets, applicability and severity floors."""
    if parsed.get("state") != "parsed":
        return parsed
    if not isinstance(inventory, dict) or not inventory:
        raise ValueError(ERROR)
    assets = {}
    for key, value in inventory.items():
        asset = _text(key, MAX_LABEL)
        if not asset.startswith("bes-") or not asset[4:].isdigit():
            raise ValueError(ERROR)
        if not isinstance(value, dict) or set(value) != {"impact", "requirements"}:
            raise ValueError(ERROR)
        impact = value["impact"]
        if impact not in IMPACTS:
            raise ValueError(ERROR)
        declared = value["requirements"]
        if not isinstance(declared, list) or not 1 <= len(declared) <= MAX_ASSETS:
            raise ValueError(ERROR)
        folded = []
        for raw in declared:
            req = normalize_requirement(raw)
            if req in folded:
                raise ValueError(ERROR)
            folded.append(req)
        assets[asset] = {"impact": impact, "requirements": tuple(folded)}
    known = {item["id"] for item in parsed["violations"]}
    for vid in parsed["mitigations"]:
        if vid not in known:
            raise ValueError(ERROR)
    records = {}
    for item in parsed["violations"]:
        asset = assets.get(item["asset"])
        if asset is None:
            raise ValueError(ERROR)
        if item["requirement"] not in asset["requirements"]:
            raise ValueError(ERROR)
        if SEVERITY_RANK[item["severity"]] < SEVERITY_RANK[FLOOR[asset["impact"]]]:
            raise ValueError(ERROR)
        record = dict(item)
        record["impact"] = asset["impact"]
        record["due"] = item["discovered"] + DAYS[item["severity"]]
        mitigation = parsed["mitigations"].get(item["id"])
        if mitigation is not None:
            if mitigation["submitted"] < item["discovered"]:
                raise ValueError(ERROR)
            record["submitted"] = mitigation["submitted"]
            record["mitigation"] = mitigation["id"]
        else:
            record["submitted"] = None
            record["mitigation"] = ""
        records[item["id"]] = record
    records = dict(sorted(records.items()))
    state = {"state": "classified", "id": parsed["id"], "violations": records}
    return _base(state, "classify")


def evaluate_violations(classified, now):
    """Compare each mitigation against its severity clock."""
    if classified.get("state") != "classified":
        return classified
    now = _stamp(now)
    records = {}
    for vid, item in classified["violations"].items():
        if item["submitted"] is None:
            status = "unmitigated"
        elif item["submitted"] > item["due"]:
            status = "overdue"
        else:
            status = "mitigated"
        records[vid] = {
            "asset": item["asset"],
            "impact": item["impact"],
            "severity": item["severity"],
            "due": item["due"],
            "status": status,
        }
    state = dict(classified)
    state["violations"] = records
    state["now"] = now
    state["state"] = "evaluated"
    return _base(state, "evaluate")


def judge(state, policy=DEFAULT_POLICY):
    """Decide the verdict a policy draws from the evaluated violations."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    if state.get("state") != "evaluated":
        return state
    blocking = []
    for vid in sorted(state["violations"]):
        item = state["violations"][vid]
        if item["status"] == "overdue":
            blocking.append(vid)
        elif item["status"] == "unmitigated":
            if item["impact"] in ("high", "medium") or policy == "strict":
                blocking.append(vid)
    verdict = "fail" if blocking else "pass"
    state = dict(state)
    state["verdict"] = verdict
    state["counts"] = {"violations": len(state["violations"]), "blocking": blocking}
    state["state"] = "judged"
    return _base(state, "policy")


def run_cip_review(inventory, document, now, policy=DEFAULT_POLICY):
    """Walk parse, classify, evaluate, policy and report for one register."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    try:
        parsed = load_register(document)
    except ValueError:
        return _reject("parse", "malformed_register")
    try:
        classified = classify_violations(parsed, inventory)
    except ValueError:
        return _reject("classify", "inapplicable_violation")
    try:
        evaluated = evaluate_violations(classified, now)
    except ValueError:
        return _reject("evaluate", "misdated_mitigation")
    if evaluated.get("state") != "evaluated":
        return _reject("evaluate", "misdated_mitigation")
    judged = judge(evaluated, policy)
    return {
        "state": "reported",
        "stage": "report",
        "reason": "",
        "stages": list(STAGES),
        "verdict": judged["verdict"],
        "violations": {vid: dict(item) for vid, item in judged["violations"].items()},
        "counts": dict(judged["counts"]),
        "policy": policy,
    }