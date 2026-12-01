#!/usr/bin/env python3
"""Build Gemara policies and control catalogs from the compliance collection rule lists.

The OpenSCAP provider reads adherence.assessment-plans[].id as a ComplianceAsCode
short rule name and prefixes xccdf_org.ssgproject.content_rule_ itself. Catalog
assessment-requirement ids use that same short name.

Source files are the rule YAML shipped in each security.compliance_* collection.
Re-run this script after those lists change. Do not edit the generated YAML.
"""

from __future__ import annotations

import copy
import sys
from pathlib import Path

try:
    import yaml
except ImportError:
    sys.stderr.write("PyYAML is required: python3 -m pip install pyyaml\n")
    sys.exit(1)

ROOT = Path(__file__).resolve().parents[1]
POC = ROOT.parent
PIPELINES = POC / "aap-compliance-pipelines" / "profiles"

GEMARA_VERSION = "v0.17.0-dev"
GENERATED_ON = "2026-12-01T00:00:00Z"

AUTHOR = {
    "id": "aap-complytime",
    "name": "AAP ComplyTime",
    "type": "Software",
}

CONTACTS = {
    "responsible": [
        {
            "name": "Automation Controller",
            "affiliation": "Ansible Automation Platform",
        }
    ],
    "accountable": [
        {
            "name": "Automation Controller",
            "affiliation": "Ansible Automation Platform",
        }
    ],
}

OPENSCAP_METHOD = {
    "id": "openscap-automated",
    "type": "Behavioral",
    "mode": "Automated",
    "required": True,
    "description": "OpenSCAP evaluates the SCAP Security Guide rule on the host.",
    "executor": {
        "id": "openscap",
        "name": "OpenSCAP",
        "type": "Software",
    },
}

REMEDIATION_METHOD = {
    "id": "cac-ansible",
    "type": "Remediation",
    "mode": "Automated",
    "required": False,
    "description": (
        "ComplianceAsCode Ansible tasks selected by job tags. "
        "A rule value such as var_accounts_tmout is an extra var on that launch."
    ),
    "executor": {
        "id": "ansible",
        "name": "Ansible",
        "type": "Software",
    },
}

# Parameter known to the remediation playbook. The policy names it.
# The number still arrives as an Ansible extra var, and the on/off choice
# stays in the portal selection.
ACCOUNTS_TMOUT = {
    "id": "var_accounts_tmout",
    "label": "Shell inactivity timeout",
    "description": "Seconds before the shell times out. Remediation reads the Ansible variable var_accounts_tmout.",
}

PROFILES = (
    {
        "id": "rhel9-stig",
        "rules": PIPELINES
        / "rhel9-stig/ansible_collections/security/compliance_rhel9_stig/rules/stig_rhel9.yml",
        "title": "DISA STIG for Red Hat Enterprise Linux 9",
        "framework": "DISA STIG",
        "content_version": "V2R8",
        "oscap_profile": "stig",
        "xccdf_profile": "xccdf_org.ssgproject.content_profile_stig",
        "applicability": "rhel9-stig",
        "applicability_title": "RHEL 9 DISA STIG",
        "applicability_description": "Rules selected by the SCAP Security Guide stig profile for RHEL 9.",
    },
    {
        "id": "rhel9-cis-l1",
        "rules": PIPELINES
        / "rhel9-cis-l1/ansible_collections/security/compliance_rhel9_cis_l1/rules/cis_l1_rhel9.yml",
        "title": "CIS Benchmark for Red Hat Enterprise Linux 9 Level 1 Server",
        "framework": "CIS",
        "content_version": "v1.0.0",
        "oscap_profile": "cis_server_l1",
        "xccdf_profile": "xccdf_org.ssgproject.content_profile_cis_server_l1",
        "applicability": "rhel9-cis-l1",
        "applicability_title": "RHEL 9 CIS Level 1 Server",
        "applicability_description": "Rules selected by the SCAP Security Guide cis_server_l1 profile for RHEL 9.",
    },
    {
        "id": "rhel9-cis-l2",
        "rules": PIPELINES
        / "rhel9-cis-l2/ansible_collections/security/compliance_rhel9_cis_l2/rules/cis_l2_rhel9.yml",
        "title": "CIS Benchmark for Red Hat Enterprise Linux 9 Level 2 Server",
        "framework": "CIS",
        "content_version": "v1.0.0",
        "oscap_profile": "cis",
        "xccdf_profile": "xccdf_org.ssgproject.content_profile_cis",
        "applicability": "rhel9-cis-l2",
        "applicability_title": "RHEL 9 CIS Level 2 Server",
        "applicability_description": "Rules selected by the SCAP Security Guide cis profile for RHEL 9. This list includes the Level 1 rules.",
    },
)


def oneline(value: object, fallback: str) -> str:
    text = " ".join(str(value or "").split())
    return text or fallback


def load_rules(path: Path) -> list[dict]:
    if not path.is_file():
        raise SystemExit(f"rule list not found: {path}")
    document = yaml.safe_load(path.read_text())
    rules = document.get("rules") or []
    if not rules:
        raise SystemExit(f"no rules in {path}")
    ids = [rule["id"] for rule in rules]
    if len(ids) != len(set(ids)):
        raise SystemExit(f"duplicate rule ids in {path}")
    declared = (document.get("profile") or {}).get("rule_count")
    if declared is not None and declared != len(rules):
        raise SystemExit(f"{path} declares {declared} rules and contains {len(rules)}")
    return rules


def assessment_plan(rule_id: str) -> dict:
    plan = {
        "id": rule_id,
        "requirement-id": rule_id,
        "frequency": "on-demand",
        "evaluation-methods": [copy.deepcopy(OPENSCAP_METHOD)],
    }
    if rule_id == "accounts_tmout":
        plan["parameters"] = [ACCOUNTS_TMOUT]
    return plan


def control(rule: dict, applicability: str) -> dict:
    rule_id = rule["id"]
    title = oneline(rule.get("title"), rule_id)
    requirement = oneline(rule.get("check_text"), f"Rule '{rule_id}' MUST be verified.")
    remarks = "; ".join(
        part
        for part in (
            f"severity: {rule.get('severity')}" if rule.get("severity") else "",
            f"cce: {rule.get('cce_id')}" if rule.get("cce_id") else "",
            f"cis: {rule.get('cis_id')}" if rule.get("cis_id") else "",
            f"aap_impact: {rule.get('aap_impact')}" if rule.get("aap_impact") else "",
        )
        if part
    )
    entry = {
        "id": rule_id,
        "title": title,
        "objective": oneline(rule.get("description"), title),
        "group": "rhel9",
        "state": "Active",
        "assessment-requirements": [
            {
                "id": rule_id,
                "state": "Active",
                "text": requirement,
                "applicability": [applicability],
            }
        ],
    }
    if remarks:
        entry["remarks"] = remarks
    return entry


def policy_document(profile: dict, rules: list[dict]) -> dict:
    catalog_id = f"{profile['id']}-catalog"
    return {
        "title": profile["title"],
        "metadata": {
            "id": profile["id"],
            "type": "Policy",
            "gemara-version": GEMARA_VERSION,
            "version": profile["content_version"],
            "date": GENERATED_ON,
            "draft": True,
            "description": (
                f"{profile['title']}. Assessment requirement ids are ComplianceAsCode "
                f"short rule names for the SCAP Security Guide profile {profile['oscap_profile']} "
                f"({profile['xccdf_profile']}). This policy lists the full profile. "
                "Which rules a remediation launch applies is chosen per job, not stored here."
            ),
            "author": AUTHOR,
        },
        "contacts": CONTACTS,
        "scope": {"in": {"technologies": ["rhel-9"]}},
        "imports": {"catalogs": [{"reference-id": catalog_id}]},
        "adherence": {
            "evaluation-methods": [copy.deepcopy(OPENSCAP_METHOD)],
            "enforcement-methods": [copy.deepcopy(REMEDIATION_METHOD)],
            "assessment-plans": [assessment_plan(rule["id"]) for rule in rules],
        },
    }


def catalog_document(profile: dict, rules: list[dict]) -> dict:
    return {
        "title": profile["title"],
        "metadata": {
            "id": f"{profile['id']}-catalog",
            "type": "ControlCatalog",
            "gemara-version": GEMARA_VERSION,
            "version": profile["content_version"],
            "date": GENERATED_ON,
            "draft": True,
            "description": (
                f"{profile['framework']} controls for RHEL 9, one control per "
                f"SCAP Security Guide rule in {profile['oscap_profile']}."
            ),
            "author": AUTHOR,
            "applicability-groups": [
                {
                    "id": profile["applicability"],
                    "title": profile["applicability_title"],
                    "description": profile["applicability_description"],
                }
            ],
        },
        "groups": [
            {
                "id": "rhel9",
                "title": "Red Hat Enterprise Linux 9",
                "description": "Rules evaluated on a RHEL 9 host by OpenSCAP.",
            }
        ],
        "controls": [control(rule, profile["applicability"]) for rule in rules],
    }


def dump(path: Path, header: str, document: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    body = yaml.safe_dump(
        document,
        sort_keys=False,
        allow_unicode=True,
        width=1000,
        default_flow_style=False,
    )
    path.write_text(header + body)


def validate(profile: dict, rules: list[dict], policy: dict, catalog: dict) -> None:
    plan_ids = [plan["id"] for plan in policy["adherence"]["assessment-plans"]]
    requirement_ids = [
        requirement["id"]
        for control_entry in catalog["controls"]
        for requirement in control_entry["assessment-requirements"]
    ]
    if plan_ids != [rule["id"] for rule in rules]:
        raise SystemExit(f"{profile['id']}: assessment plans drifted from the rule list")
    if requirement_ids != plan_ids:
        raise SystemExit(f"{profile['id']}: catalog requirements do not match assessment plans")
    for plan in policy["adherence"]["assessment-plans"]:
        if plan["requirement-id"] != plan["id"]:
            raise SystemExit(f"{profile['id']}: {plan['id']} requirement-id differs from id")
        if plan["evaluation-methods"][0]["executor"]["id"] != "openscap":
            raise SystemExit(f"{profile['id']}: {plan['id']} is not routed to openscap")


def main() -> None:
    for profile in PROFILES:
        rules = load_rules(profile["rules"])
        policy = policy_document(profile, rules)
        catalog = catalog_document(profile, rules)
        validate(profile, rules, policy, catalog)
        destination = ROOT / "policies" / profile["id"]
        source = profile["rules"].relative_to(POC)
        header = (
            f"# Generated by scripts/build_policies.py from {source}.\n"
            "# Requirement ids are ComplianceAsCode short rule names.\n"
            "# Re-run the script after the rule list changes.\n"
        )
        dump(destination / "policy.yaml", header, policy)
        dump(destination / "catalog.yaml", header, catalog)
        print(f"{profile['id']}: {len(rules)} rules -> {destination}")


if __name__ == "__main__":
    main()
