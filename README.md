# AAP ComplyTime

Gemara policies for the three RHEL 9 benchmarks, and the playbooks that install ComplyTime and scan a host with them.

| Policy | SCAP profile | Rules |
| --- | --- | --- |
| `rhel9-stig` | `stig` | 489 |
| `rhel9-cis-l1` | `cis_server_l1` | 292 |
| `rhel9-cis-l2` | `cis` | 397 |

Each policy directory holds `policy.yaml` and `catalog.yaml`. Assessment plan ids are the ComplianceAsCode short rule names, such as `accounts_tmout`. The OpenSCAP provider adds the `xccdf_org.ssgproject.content_rule_` prefix. The policy lists the whole profile. A remediation launch still chooses rules with job tags and sends values such as `var_accounts_tmout` as extra vars.

The YAML is generated from the rule lists in `security.compliance_rhel9_stig`, `security.compliance_rhel9_cis_l1`, and `security.compliance_rhel9_cis_l2`.

```bash
python3 -m pip install pyyaml
python3 scripts/build_policies.py
```

## Run a scan

The playbook installs `complyctl` 1.2.0, `complyctl-provider-openscap` 0.3.0, `oras` 1.4.0, `openscap-scanner`, and `scap-security-guide` on the host, packs the policy into a local OCI layout, and runs `complyctl scan`. `oscap` runs on the host. The evaluation log is fetched to `/tmp/compliance-results` on the execution node.

```bash
ansible-playbook -i inventory playbooks/scan.yml -e policy_id=rhel9-stig
ansible-playbook -i inventory playbooks/scan.yml -e policy_id=rhel9-cis-l1
ansible-playbook -i inventory playbooks/scan.yml -e policy_id=rhel9-cis-l2
```

`playbooks/install_complytime.yml` only installs. `scan.yml` installs and then scans. The host must be RHEL 9. Packages that were already installed are left in place. Packages this run added are removed after the log is fetched. `complyctl` stays on the host.

`policy_id` defaults to `rhel9-stig`. `oscap_profile` overrides the short profile name. A full `xccdf_org.ssgproject.content_profile_*` value is stripped back to the short name before it is given to complyctl.

## Remediate

Remediation is a second job. The Gemara policy keeps the full rule list, and a launch chooses rules with `--tags`. The tag is the same short id as the assessment plan, such as `accounts_tmout`. A value such as `var_accounts_tmout=900` is an extra var. `--limit` chooses the hosts.

The job reads the ComplianceAsCode playbook from `scap-security-guide` on the execution node and runs those tasks on the inventory hosts. It does not run `complyctl`.

```bash
ansible-playbook -i inventory playbooks/remediate-rhel9-stig.yml --tags accounts_tmout --limit host-x -e var_accounts_tmout=900
ansible-playbook -i inventory playbooks/remediate-rhel9-cis-l1.yml --tags accounts_tmout --limit host-x -e var_accounts_tmout=900
ansible-playbook -i inventory playbooks/remediate-rhel9-cis-l2.yml --tags accounts_tmout --limit host-x -e var_accounts_tmout=900
```

On a Controller job template, set `ask_tags_on_launch`, `ask_variables_on_launch`, and `ask_inventory_on_launch`, and launch that template directly. Workflow-level job tags do not reach a child job template.
