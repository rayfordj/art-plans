# ART-19544: Operator Manifest Compliance Checks -- Implementation Plan

## Table of Contents

- [1. Background and Motivation](#1-background-and-motivation)
  - [1.1 The Immediate Trigger: NetworkPolicy RBAC](#11-the-immediate-trigger-networkpolicy-rbac)
  - [1.2 The Broader Pattern](#12-the-broader-pattern)
  - [1.3 Current State of CSV Handling in art-tools](#13-current-state-of-csv-handling-in-art-tools)
- [2. Requirements Summary](#2-requirements-summary)
- [3. Insertion Points in the Build Pipeline](#3-insertion-points-in-the-build-pipeline)
  - [3.1 Build Pipeline Overview](#31-build-pipeline-overview)
  - [3.2 Where the CSV Is Already Parsed](#32-where-the-csv-is-already-parsed)
  - [3.3 Recommended Insertion Point](#33-recommended-insertion-point)
- [4. Option A: Pure Declarative Config with Path Expression Engine](#4-option-a-pure-declarative-config-with-path-expression-engine)
  - [4.1 Overview](#41-overview)
  - [4.2 Configuration Schema](#42-configuration-schema)
  - [4.3 Assertion Engine Design](#43-assertion-engine-design)
  - [4.4 JIRA Lifecycle Management](#44-jira-lifecycle-management)
  - [4.5 Integration Architecture](#45-integration-architecture)
  - [4.6 Code Changes Summary](#46-code-changes-summary)
  - [4.7 NetworkPolicy RBAC Check Config Example](#47-networkpolicy-rbac-check-config-example)
- [5. Option B: Hybrid Pluggable Python Check Framework](#5-option-b-hybrid-pluggable-python-check-framework)
  - [5.1 Overview](#51-overview)
  - [5.2 Configuration Schema](#52-configuration-schema)
  - [5.3 Check Framework Design](#53-check-framework-design)
  - [5.4 Built-in Check: NetworkPolicy RBAC](#54-built-in-check-networkpolicy-rbac)
  - [5.5 JIRA Lifecycle Management](#55-jira-lifecycle-management)
  - [5.6 Integration Architecture](#56-integration-architecture)
  - [5.7 Code Changes Summary](#57-code-changes-summary)
- [6. Comparison: Option A vs Option B](#6-comparison-option-a-vs-option-b)
  - [6.1 Pros and Cons](#61-pros-and-cons)
  - [6.2 Dimension-by-Dimension Analysis](#62-dimension-by-dimension-analysis)
  - [6.3 Extensibility Scenario Analysis](#63-extensibility-scenario-analysis)
- [7. Recommendation](#7-recommendation)
  - [7.1 Rationale](#71-rationale)
  - [7.2 Risk Mitigation](#72-risk-mitigation)
- [8. Shared Implementation Details](#8-shared-implementation-details)
  - [8.1 OCP vs Layered Product Handling](#81-ocp-vs-layered-product-handling)
  - [8.2 JIRA Label Convention](#82-jira-label-convention)
  - [8.3 ocp-build-data Validator Changes](#83-ocp-build-data-validator-changes)
  - [8.4 Testing Strategy](#84-testing-strategy)
- [9. Implementation Roadmap](#9-implementation-roadmap)
- [10. Open Questions](#10-open-questions)
- [Appendix A: Key File Reference](#appendix-a-key-file-reference)
- [Appendix B: JIRA Ticket ART-19544 Summary](#appendix-b-jira-ticket-art-19544-summary)
- [Appendix C: FAQ-Driven Amendments (June 2026)](#appendix-c-faq-driven-amendments-june-2026)
  - [C.1 FAQ Summary and Analysis](#c1-faq-summary-and-analysis)
  - [C.2 Amendment: Conforma Violations Target Bundle Pipelines, Not FBC](#c2-amendment-conforma-violations-target-bundle-pipelines-not-fbc)
  - [C.3 Amendment: Operators Without Operands Must Be Exemptable](#c3-amendment-operators-without-operands-must-be-exemptable)
  - [C.4 Amendment: Additional Test Cases for Verb Flexibility](#c4-amendment-additional-test-cases-for-verb-flexibility)
  - [C.5 Net Impact on Option A vs Option B Recommendation](#c5-net-impact-on-option-a-vs-option-b-recommendation)

---

## 1. Background and Motivation

### 1.1 The Immediate Trigger: NetworkPolicy RBAC

A new Conforma policy (`olm.required_network_policy_rbac_for_operands`) requires that operator bundles
declare sufficient RBAC permissions to manage NetworkPolicies on behalf of their operands. The
requirement is part of OCP 5.0 compliance.

**Timeline:**
- **Now**: Policy surfaces as a warning only.
- **August 8, 2026**: Policy escalates to a release blocker. Bundles lacking the required RBAC
  will fail Conforma and be blocked from releasing.

**Technical requirement in the CSV:**
```yaml
- apiGroups:
    - networking.k8s.io
  resources:
    - networkpolicies
  verbs:
    - create
    - delete
    - update   # or "patch" -- either satisfies the requirement
```

A wildcard verb (`"*"`) also satisfies the check. Existing minor versions are excepted for z-stream
releases, but any new minor version must include the required RBAC.

**Enforcement scope:** Conforma evaluates this policy against **operator-bundle pipeline images**,
not FBC images. The policy is strictly scoped to NetworkPolicy support for operands -- it does not
apply to NetworkPolicies for the operator bundle itself. Operators that do not manage operands
should be exempt; the upstream Conforma team has filed **CLOUDDST-32701** to investigate a
Conforma-side fix.

Source: [Konflux Announce - operatorframework-pgm](https://groups.google.com/a/redhat.com/g/operatorframework-pgm/c/JDE8da1VyXY/m/msyWfvPJAgAJ)

### 1.2 The Broader Pattern

The NetworkPolicy RBAC check is the first in what is expected to be a series of similar requirements.
Future checks will likely also involve verifying specific entries, values, or structures in a bundle's
ClusterServiceVersion (CSV) YAML. The solution must be designed for extensibility -- adding a new
check should be a minimal, predictable change rather than a re-architecture.

### 1.3 Current State of CSV Handling in art-tools

Today, art-tools treats CSV files primarily as carriers of:
- Version metadata (`metadata.name`, `spec.version`)
- Image references (replaced with digest-pinned pullspecs)
- Subscription labels (`operators.openshift.io/valid-subscription`)
- Related images (`spec.relatedImages`)
- Skip ranges (`olm.skipRange` annotation)

**No existing code inspects CSV RBAC rules** (`spec.install.spec.clusterPermissions`,
`spec.install.spec.permissions`), labels, or other compliance-relevant fields. Any validation of
these fields would be entirely new functionality.

Key code paths that already parse the CSV:

| Stage | File | Method | CSV Access |
|-------|------|--------|------------|
| Bundle rebase | `konflux_olm_bundler.py` | `_rebase_dir()` | `yaml.safe_load(content)` at line 225 |
| FBC rebase | `konflux_fbc.py` | `_rebase_dir()` | `_load_csv_from_bundle()` at line 1160 |
| FBC import | `konflux_fbc.py` | `_fetch_csv_from_git()` | Clones repo, loads CSV from manifests |
| Elliott verify | `verify_attached_operators_cli.py` | `_download_bundle_csv()` | Downloads from Brew, validates datestamps |

---

## 2. Requirements Summary

From [ART-19544](https://redhat.atlassian.net/browse/ART-19544) and the Konflux announcement:

| # | Requirement | Priority |
|---|------------|----------|
| R1 | Checks are driven by declarative config in ocp-build-data | Must |
| R2 | Checks evaluate operator CSV manifests for required declarations | Must |
| R3 | A JIRA bug is auto-filed when an operator is non-compliant | Must |
| R4 | A JIRA bug is auto-closed when the operator becomes compliant | Must |
| R5 | Existing bugs are found via label queries (no duplicates) | Must |
| R6 | Adding a new manifest check requires minimal change | Must |
| R7 | Variable substitution works in JIRA templates | Must |
| R8 | Checks run at FBC rebase time | Must |
| R9 | Works for OCP and layered products (Logging, MTC, OADP, etc.) | Must |
| R10 | Check definitions support expiration (`until` date) | Should |
| R11 | Dry-run mode for testing without filing bugs | Should |
| R12 | Operators without operands can be exempted from specific checks (via `exclude_packages` config) | Must |

---

## 3. Insertion Points in the Build Pipeline

### 3.1 Build Pipeline Overview

```mermaid
flowchart LR
    subgraph stage1 [Operator Image Build]
        A[ocp-build-data config] --> B["doozer rebase + build"]
    end
    subgraph stage2 [Bundle Build]
        B --> C["KonfluxOlmBundleRebaser._rebase_dir()"]
        C -->|"CSV parsed here<br/>(from source repo)"| D["Bundle image built"]
    end
    subgraph stage3 [FBC Build]
        D --> E["KonfluxFbcRebaser._rebase_dir()"]
        E -->|"CSV loaded from<br/>built bundle image"| F["FBC catalog updated"]
        F --> G["FBC image built"]
    end
    subgraph stage4 [Release]
        G --> H["Conforma / EC verification"]
        H --> I["Ship"]
    end
```

### 3.2 Where the CSV Is Already Parsed

**Bundle rebase** (`konflux_olm_bundler.py:224`):
```python
csv = yaml.safe_load(content)
csv['metadata']['annotations']['operators.openshift.io/valid-subscription'] = ...
```
At this point the CSV is loaded from the operator's *source repository*. This is the earliest
opportunity, but the CSV here is pre-modification (image refs not yet fully replaced).

**FBC rebase** (`konflux_fbc.py:1160`):
```python
csv = await self._load_csv_from_bundle(bundle_build, manifests_dir)
olm_skip_range = csv.get("metadata", {}).get("annotations", {}).get("olm.skipRange", None)
```
At this point the CSV is extracted from the *built bundle image*. This is the final form of the CSV
as it will ship. RBAC rules and other structural content are identical between source and built
forms -- ART's modifications only touch image refs, annotations, and relatedImages.

### 3.3 Recommended Insertion Point

**FBC rebase** is the correct insertion point for both options because:

1. The CSV is already loaded into a dict (`csv` variable) at line 1160 of `konflux_fbc.py`.
2. Conforma enforces the NetworkPolicy RBAC policy at the **bundle pipeline** level, not at FBC
   (see [Appendix C.2](#c2-amendment-conforma-violations-target-bundle-pipelines-not-fbc)). ART's
   check at FBC rebase time therefore serves as a **proactive early warning** during stream/nightly
   builds -- catching non-compliance before bundle release verification is even reached.
3. `group_config` is accessible via `metadata.runtime.group_config`, providing access to
   check definitions stored in ocp-build-data.
4. Both OCP and layered product FBC rebases flow through the same `KonfluxFbcRebaser._rebase_dir()`
   method.
5. The JIRA ticket explicitly states "at FBC rebase time."

**Secondary insertion point -- bundle rebase**: Since Conforma itself targets bundle images,
bundle rebase (`konflux_olm_bundler.py` line 224) is a natural secondary insertion point aligned
with where enforcement actually occurs. The check runner's `evaluate()` API is stage-agnostic --
it accepts a parsed CSV dict regardless of which pipeline stage provides it. For the initial
implementation, FBC rebase remains the primary insertion point (where JIRA sync is batched), but
adding a bundle-time invocation later is a one-line change.

The check results are **advisory** (log + JIRA bug), not blocking. The FBC rebase continues
regardless. This matches the intent: warn early so teams can fix before Conforma blocks at release.

---

## 4. Option A: Pure Declarative Config with Path Expression Engine

### 4.1 Overview

All check logic is defined as YAML configuration in ocp-build-data's `group.yml`. A generic
evaluation engine in doozer interprets path expressions and assertions against the parsed CSV dict.
Adding a new check is purely a config change -- no Python code modifications needed.

```mermaid
flowchart TD
    subgraph obdConfig ["ocp-build-data (group.yml)"]
        MC["manifest_checks:<br/>- name: network_policy_rbac<br/>  path: ...install.spec.clusterPermissions...<br/>  assertion: rbac_contains<br/>  ..."]
    end
    subgraph doozerEngine ["doozer (new module)"]
        E["ManifestCheckEngine"]
        E -->|"load checks"| MC
        E -->|"evaluate CSV"| CSV["Parsed CSV dict"]
        E -->|"produce results"| R["CheckResult list"]
    end
    subgraph jiraSync ["JIRA Sync (pyartcd or doozer)"]
        R --> J["_sync_manifest_check_jira()"]
        J -->|"file/close"| JIRA["JIRA ART project"]
    end
    subgraph fbcRebase ["FBC Rebase"]
        FB["_rebase_dir()"] -->|"calls"| E
    end
```

### 4.2 Configuration Schema

In `ocp-build-data` `group.yml` (or a separate `manifest_checks.yml` loaded by the group):

```yaml
manifest_checks:
  - name: network_policy_rbac
    description: "Operator must declare NetworkPolicy RBAC for operands"
    enabled: true
    exclude_packages:             # operators exempt from this check (e.g., no operands)
      - "some-operator-without-operands"
    # JSONPath-like dot notation into the CSV dict
    # Evaluated against spec.install.spec.clusterPermissions[*].rules[*]
    target: "spec.install.spec.clusterPermissions[*].rules"
    assertion:
      type: rbac_contains
      params:
        apiGroups: ["networking.k8s.io"]
        resources: ["networkpolicies"]
        verbs_any_of: [["create", "delete", "update"], ["create", "delete", "patch"], ["*"]]
    jira:
      project: "ART"
      issue_type: "Task"
      summary: >-
        Operator {{ package_name }} missing NetworkPolicy RBAC declaration
      description: |
        Operator *{{ package_name }}* in group *{{ group }}* does not declare the required
        NetworkPolicy RBAC in its ClusterServiceVersion manifests.

        This is required for OCP 5.0 compliance. The CSV must include a clusterPermissions
        rule for `networking.k8s.io/networkpolicies` with verbs `create`, `delete`, and
        `update` or `patch`.

        Reference: https://groups.google.com/a/redhat.com/g/operatorframework-pgm/c/JDE8da1VyXY

        Affected operator: {{ package_name }}
        Group: {{ group }}
        Bundle NVR: {{ bundle_nvr }}
      labels:
        - "art:manifest-check"
        - "art:check:{{ check_name }}"
        - "art:package:{{ package_name }}"
        - "art:group:{{ group }}"
      components: ["long-term"]
    until: "2027-06-01"  # optional expiration date
```

### 4.3 Assertion Engine Design

The engine would support a small set of assertion types, each implemented as a function:

| Assertion Type | Description | Use Case |
|---------------|-------------|----------|
| `exists` | Path resolves to a non-null value | "Field X must be present" |
| `equals` | Path value equals expected | "Label X must be Y" |
| `matches` | Path value matches regex | "Version must match pattern" |
| `contains` | List at path contains value | "List must include item" |
| `rbac_contains` | Specialized: any rule in the rules list matches apiGroups + resources + verbs | NetworkPolicy RBAC check |

New module: `doozer/doozerlib/manifest_checks.py`

```python
@dataclass
class CheckResult:
    check_name: str
    package_name: str
    group: str
    bundle_nvr: str
    passed: bool
    message: str

class ManifestCheckEngine:
    def __init__(self, checks_config: list[dict], group: str):
        self.checks = self._load_checks(checks_config)
        self.group = group

    def evaluate(self, csv: dict, package_name: str, bundle_nvr: str) -> list[CheckResult]:
        results = []
        for check in self.checks:
            if not check.get("enabled", True):
                continue
            if check.get("until") and datetime.now() > parse_date(check["until"]):
                continue
            passed = self._run_assertion(csv, check["target"], check["assertion"])
            results.append(CheckResult(
                check_name=check["name"],
                package_name=package_name,
                group=self.group,
                bundle_nvr=bundle_nvr,
                passed=passed,
                message="" if passed else check.get("description", ""),
            ))
        return results

    def _run_assertion(self, csv, target, assertion):
        value = self._resolve_path(csv, target)
        assertion_type = assertion["type"]
        if assertion_type == "exists":
            return value is not None
        elif assertion_type == "rbac_contains":
            return self._check_rbac_contains(value, assertion["params"])
        # ... other assertion types
```

**Path resolution**: A simple dot-notation path resolver with `[*]` wildcard for list iteration.
This is intentionally simpler than full JSONPath -- just enough for CSV structures. A tiny recursive
function (~30 lines) can resolve paths like `spec.install.spec.clusterPermissions[*].rules`.

### 4.4 JIRA Lifecycle Management

Follows the proven `images_health.py:_sync_jira_for_label()` pattern:

1. **Query existing open bugs**: `project = ART AND labels = "art:manifest-check" AND labels = "art:check:{check_name}" AND statusCategory != Done`
2. **Index by** `(package_name, group)` from labels.
3. **For each failing check**: if bug exists, update description; if not, create with rendered template.
4. **For each existing bug with no matching failure**: close (operator is now compliant).
5. **Jinja2 rendering** of summary/description via existing `JIRAClient.render_jira_template()`.

### 4.5 Integration Architecture

```mermaid
sequenceDiagram
    participant CLI as FbcRebaseAndBuildCli.run()
    participant Rebaser as KonfluxFbcRebaser._rebase_dir()
    participant Engine as ManifestCheckEngine
    participant JIRA as JIRA Sync

    CLI->>Rebaser: rebase(metadata, bundle_build, ...)
    Rebaser->>Rebaser: csv = _load_csv_from_bundle(...)
    Rebaser->>Engine: evaluate(csv, package_name, bundle_nvr)
    Engine-->>Rebaser: list[CheckResult]
    Rebaser-->>CLI: returns (continues rebase)
    Note over CLI: After all operators rebased
    CLI->>JIRA: sync_manifest_check_results(all_results)
    JIRA->>JIRA: Query existing bugs by labels
    JIRA->>JIRA: File new / close resolved
```

The JIRA sync happens **after** all FBC rebases complete (batch sync), not inline during each
rebase. This minimizes JIRA API calls and avoids blocking the rebase pipeline on JIRA availability.

### 4.6 Code Changes Summary

| File | Change | Lines (est.) |
|------|--------|-------------|
| `doozer/doozerlib/manifest_checks.py` | **New**: `ManifestCheckEngine`, assertion functions, `CheckResult` | ~200 |
| `doozer/doozerlib/backend/konflux_fbc.py` | Add `evaluate` call in `_rebase_dir()` after CSV load | ~10 |
| `doozer/doozerlib/cli/fbc.py` | Collect results, pass to JIRA sync in `FbcRebaseAndBuildCli.run()` | ~30 |
| `doozer/doozerlib/manifest_check_jira.py` | **New**: JIRA sync logic (modeled on `images_health._sync_jira_for_label`) | ~120 |
| `doozer/tests/test_manifest_checks.py` | **New**: Unit tests for engine + assertions | ~300 |
| `ocp-build-data-validator/...schema.json` | Add `manifest_checks` schema to group config validation | ~60 |
| ocp-build-data `group.yml` | Add `manifest_checks` section | ~30 |

**Total estimated new/changed lines**: ~750

### 4.7 NetworkPolicy RBAC Check Config Example

The `rbac_contains` assertion for the immediate NetworkPolicy requirement:

```yaml
manifest_checks:
  - name: network_policy_rbac
    description: >-
      CSV must declare clusterPermissions for networking.k8s.io/networkpolicies
      with verbs create, delete, and update or patch (OCP 5.0 compliance).
    enabled: true
    exclude_packages:             # operators exempt from this check (e.g., no operands)
      - "some-operator-without-operands"
    target: "spec.install.spec.clusterPermissions[*].rules"
    assertion:
      type: rbac_contains
      params:
        apiGroups: ["networking.k8s.io"]
        resources: ["networkpolicies"]
        verbs_any_of:
          - ["create", "delete", "update"]
          - ["create", "delete", "patch"]
          - ["*"]
    jira:
      project: "ART"
      issue_type: "Task"
      summary: "Operator {{ package_name }} missing NetworkPolicy RBAC declaration"
      description: |
        Operator *{{ package_name }}* in group *{{ group }}* does not declare the required
        NetworkPolicy RBAC in its CSV clusterPermissions.

        *Requirement:* The CSV must include a clusterPermissions rule for
        `networking.k8s.io/networkpolicies` with verbs `create`, `delete`, and
        `update` or `patch`.

        *Deadline:* August 8, 2026 for new minor versions.

        *Reference:* [operatorframework-pgm announcement|https://groups.google.com/a/redhat.com/g/operatorframework-pgm/c/JDE8da1VyXY]

        *Affected operator:* {{ package_name }}
        *Group:* {{ group }}
        *Bundle NVR:* {{ bundle_nvr }}
      labels:
        - "art:manifest-check"
        - "art:check:network_policy_rbac"
        - "art:package:{{ package_name }}"
        - "art:group:{{ group }}"
      components: ["long-term"]
```

---

## 5. Option B: Hybrid Pluggable Python Check Framework

### 5.1 Overview

Each check is a Python class implementing a common interface. ocp-build-data config controls which
checks are enabled and provides parameters (JIRA templates, thresholds, etc.), but the check logic
itself lives in Python code. Adding a new check requires a small Python class (~20-50 lines) plus
a config entry.

```mermaid
flowchart TD
    subgraph obdConfig ["ocp-build-data (group.yml)"]
        MC["manifest_checks:<br/>- name: network_policy_rbac<br/>  enabled: true<br/>  params: ...<br/>  jira: ..."]
    end
    subgraph doozerFramework ["doozer (check framework)"]
        REG["CheckRegistry"]
        REG -->|"looks up"| NP["NetworkPolicyRbacCheck"]
        REG -->|"looks up"| FUT["FutureCheck2"]
        REG -->|"looks up"| FUT2["FutureCheck3"]
        NP -->|"implements"| IFC["ManifestCheck ABC"]
        FUT -->|"implements"| IFC
        FUT2 -->|"implements"| IFC
    end
    subgraph execution [Execution]
        E["ManifestCheckRunner"]
        E -->|"loads config"| MC
        E -->|"resolves checks"| REG
        E -->|"runs each"| IFC
        E -->|"collect results"| R["CheckResult list"]
    end
    subgraph jiraSync ["JIRA Sync"]
        R --> J["sync_manifest_check_results()"]
    end
```

### 5.2 Configuration Schema

In `ocp-build-data` `group.yml`:

```yaml
manifest_checks:
  - name: network_policy_rbac   # must match a registered check class
    enabled: true
    exclude_packages:            # operators exempt from this check (e.g., no operands)
      - "some-operator-without-operands"
    params:                      # check-specific parameters
      apiGroups: ["networking.k8s.io"]
      resources: ["networkpolicies"]
      required_verbs: ["create", "delete"]
      additional_verb_any: ["update", "patch"]
    jira:
      project: "ART"
      issue_type: "Task"
      summary: "Operator {{ package_name }} missing NetworkPolicy RBAC declaration"
      description: |
        ...same template as Option A...
      labels:
        - "art:manifest-check"
        - "art:check:{{ check_name }}"
        - "art:package:{{ package_name }}"
        - "art:group:{{ group }}"
      components: ["long-term"]
    until: "2027-06-01"
```

### 5.3 Check Framework Design

New module: `doozer/doozerlib/manifest_checks.py`

```python
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any

@dataclass
class CheckResult:
    check_name: str
    package_name: str
    group: str
    bundle_nvr: str
    passed: bool
    message: str
    skipped: bool = False

class ManifestCheck(ABC):
    """Base class for all manifest compliance checks."""

    name: str  # must match the config name

    @abstractmethod
    def evaluate(self, csv: dict, params: dict) -> tuple[bool, str]:
        """Evaluate the check against a parsed CSV.

        Returns (passed, message) where message explains failure.
        """
        ...

class NetworkPolicyRbacCheck(ManifestCheck):
    name = "network_policy_rbac"

    def evaluate(self, csv: dict, params: dict) -> tuple[bool, str]:
        cluster_perms = (
            csv.get("spec", {}).get("install", {}).get("spec", {})
            .get("clusterPermissions", [])
        )
        required_api = set(params.get("apiGroups", []))
        required_res = set(params.get("resources", []))
        required_verbs = set(params.get("required_verbs", []))
        additional_any = set(params.get("additional_verb_any", []))

        for perm in cluster_perms:
            for rule in perm.get("rules", []):
                if not required_api.issubset(set(rule.get("apiGroups", []))):
                    continue
                if not required_res.issubset(set(rule.get("resources", []))):
                    continue
                verbs = set(rule.get("verbs", []))
                if "*" in verbs:
                    return True, ""
                if required_verbs.issubset(verbs) and verbs & additional_any:
                    return True, ""
        return False, f"No clusterPermissions rule found for {required_api}/{required_res}"

# Registry of all available checks
_REGISTRY: dict[str, type[ManifestCheck]] = {}

def register_check(cls: type[ManifestCheck]):
    _REGISTRY[cls.name] = cls
    return cls

# Register built-in checks
register_check(NetworkPolicyRbacCheck)

class ManifestCheckRunner:
    def __init__(self, checks_config: list[dict], group: str):
        self.checks_config = checks_config
        self.group = group

    def evaluate(self, csv: dict, package_name: str, bundle_nvr: str) -> list[CheckResult]:
        results = []
        for config in self.checks_config:
            name = config["name"]
            if not config.get("enabled", True):
                continue
            if config.get("until") and datetime.now() > parse_date(config["until"]):
                continue
            if package_name in config.get("exclude_packages", []):
                results.append(CheckResult(
                    check_name=name, package_name=package_name,
                    group=self.group, bundle_nvr=bundle_nvr,
                    passed=True, message="Package excluded from check",
                    skipped=True,
                ))
                continue
            check_cls = _REGISTRY.get(name)
            if not check_cls:
                logger.warning("Unknown manifest check: %s", name)
                continue
            check = check_cls()
            passed, message = check.evaluate(csv, config.get("params", {}))
            results.append(CheckResult(
                check_name=name,
                package_name=package_name,
                group=self.group,
                bundle_nvr=bundle_nvr,
                passed=passed,
                message=message,
            ))
        return results
```

### 5.4 Built-in Check: NetworkPolicy RBAC

The `NetworkPolicyRbacCheck` class (shown above) directly inspects the CSV Python dict. It
navigates `spec.install.spec.clusterPermissions[*].rules[*]` and checks for the required
apiGroups, resources, and verbs. The logic is explicit, readable, and testable in isolation.

The `params` dict from config allows tuning without code changes:
- Change required apiGroups/resources/verbs
- Adjust which additional verb alternatives are accepted

**Operand-less operator exemption**: Operators that do not manage operands should be exempt from
this check (see [CLOUDDST-32701](https://issues.redhat.com/browse/CLOUDDST-32701)). The primary
mechanism is the `exclude_packages` list in config. As a future enhancement, the check class could
add heuristic operand detection -- inspecting `spec.relatedImages` or checking whether
`bundle_build.operand_nvrs` is empty -- to auto-skip operand-less operators and log the reason.
This kind of cross-field, cross-source conditional logic is natural in a Python check class
(Option B) but not feasible in Option A's declarative path-expression DSL.

### 5.5 JIRA Lifecycle Management

Identical to Option A -- uses the same `_sync_jira_for_label()` pattern from `images_health.py`.
The JIRA template and label convention are config-driven in both options.

### 5.6 Integration Architecture

```mermaid
sequenceDiagram
    participant CLI as FbcRebaseAndBuildCli.run()
    participant Rebaser as KonfluxFbcRebaser._rebase_dir()
    participant Runner as ManifestCheckRunner
    participant Check as NetworkPolicyRbacCheck
    participant JIRA as JIRA Sync

    CLI->>Rebaser: rebase(metadata, bundle_build, ...)
    Rebaser->>Rebaser: csv = _load_csv_from_bundle(...)
    Rebaser->>Runner: evaluate(csv, package_name, bundle_nvr)
    Runner->>Runner: Look up check class from registry
    Runner->>Check: check.evaluate(csv, params)
    Check-->>Runner: (passed=False, message="...")
    Runner-->>Rebaser: list[CheckResult]
    Rebaser-->>CLI: returns (continues rebase)
    Note over CLI: After all operators rebased
    CLI->>JIRA: sync_manifest_check_results(all_results)
```

### 5.7 Code Changes Summary

| File | Change | Lines (est.) |
|------|--------|-------------|
| `doozer/doozerlib/manifest_checks.py` | **New**: `ManifestCheck` ABC, `CheckResult` (with `skipped` state), `ManifestCheckRunner` (with `exclude_packages` handling), registry, `NetworkPolicyRbacCheck` | ~200 |
| `doozer/doozerlib/backend/konflux_fbc.py` | Add `evaluate` call in `_rebase_dir()` after CSV load | ~10 |
| `doozer/doozerlib/cli/fbc.py` | Collect results, pass to JIRA sync in `FbcRebaseAndBuildCli.run()` | ~30 |
| `doozer/doozerlib/manifest_check_jira.py` | **New**: JIRA sync logic | ~120 |
| `doozer/tests/test_manifest_checks.py` | **New**: Unit tests for framework + checks | ~350 |
| `ocp-build-data-validator/...schema.json` | Add `manifest_checks` schema | ~40 |
| ocp-build-data `group.yml` | Add `manifest_checks` section | ~25 |

**Total estimated new/changed lines**: ~775

---

## 6. Comparison: Option A vs Option B

### 6.1 Pros and Cons

| Dimension | Option A: Pure Declarative | Option B: Hybrid Framework |
|-----------|--------------------------|---------------------------|
| **Adding a simple check** (e.g., "field X must exist") | Config-only change. No PR to art-tools needed. | Config entry + trivial Python class (~15 lines). art-tools PR required. |
| **Adding a complex check** (e.g., cross-field validation, conditional logic) | Must extend the assertion engine with a new assertion type -- code change anyway, plus the config becomes a DSL. | Write a Python class with full language power. Config entry points to it. Natural and straightforward. |
| **Readability of check logic** | Logic is implicit in config DSL. `rbac_contains` with nested `params` is less immediately clear than Python code. | Logic is explicit Python. A developer can read the check class and understand exactly what it does. |
| **Testability** | Must test the generic engine + each assertion type + the config parsing. Config errors (typos in paths) surface at runtime. | Each check class has focused unit tests. Type hints and IDE support catch errors at dev time. |
| **Config validation** | Config schema must validate path expressions, assertion types, and params -- complex JSON Schema. | Config schema only validates `name`, `enabled`, `params` (free-form), `jira` template. Simpler. |
| **Risk of config errors** | Higher. A typo in a path expression or assertion params silently passes (no match found = check fails open or closed depending on design). | Lower. Check logic is tested code. Config only controls enablement and parameters. |
| **Dependency on ocp-build-data PRs** | New check = ocp-build-data PR only. | New check = art-tools PR (code) + ocp-build-data PR (config). |
| **Runtime safety** | Path expression engine is a mini-interpreter. Edge cases in YAML structures can cause unexpected results. | Python code with type hints. Standard debugging and error handling. |
| **Reuse across tools** | Engine could be used in other tools (elliott, validators). | Check classes could be imported by other tools. |
| **Onboarding new contributors** | Must learn the DSL (path expressions, assertion types). | Standard Python. Follows existing art-tools patterns. |

### 6.2 Dimension-by-Dimension Analysis

**Longevity**: Option B wins. As requirements grow more complex (and they will -- the announcement
says "broader requirement for OCP 5.0 compliance"), Python check classes can handle arbitrary logic.
Option A's DSL will accumulate assertion types, becoming a poorly-specified language.

**Sustainability**: Option B wins. Each check is a self-contained class with its own tests. The
framework is thin (~60 lines for the runner + registry). Option A's engine must handle every
possible assertion pattern generically, which means more code and more edge cases over time.

**Adaptability**: Tie for simple checks; Option B wins for complex ones. Option A can handle
"field exists" and "field equals" checks with zero code. But when a future check requires
"if field A is present AND field B has value X, then field C must contain Y" -- Option A's DSL
becomes unwieldy. Option B handles this naturally.

**Clean minimal precision**: Option B wins. The insertion point into `konflux_fbc.py` is identical
(~10 lines) for both options. The difference is in the check evaluation layer. Option B's check
classes are minimal, focused, and precisely testable. Option A's generic engine trades precision for
generality, but generality has diminishing returns when the domain (CSV compliance checks) is narrow.

**Velocity for the first check**: Roughly equal. Both require the same framework scaffolding (result
types, JIRA sync, integration wiring). Option A saves one file (no check class), but needs a more
complex assertion engine.

### 6.3 Extensibility Scenario Analysis

Consider three future checks of increasing complexity:

**Scenario 1: "CSV must have label `operatorframework.io/suggested-namespace`"**
- Option A: Add config entry with `target: "metadata.labels['operatorframework.io/suggested-namespace']"`, `assertion: { type: exists }`. Zero code.
- Option B: Write a 15-line `SuggestedNamespaceLabelCheck` class + config entry. Trivial art-tools PR.

**Scenario 2: "CSV must declare specific `installModes` based on the operator's scope"**
- Option A: Need a new assertion type like `install_modes_match` with custom params. Must extend the engine -- code change.
- Option B: Write a `InstallModesCheck` class (~30 lines) that reads scope from params and validates. Natural.

**Scenario 3: "If operator bundles for OCP >= 5.0, all operand images must have a specific label in their Dockerfile"**
- Option A: Cannot express this. The check requires accessing data outside the CSV (operand image labels). Must break the pure-config model.
- Option B: The check class can accept additional context (operand image info is available from `bundle_build.operand_nvrs`). Framework naturally extends.

**Scenario 4: "Operators without operands should be exempt from the NetworkPolicy RBAC check"**
(Real-world case from FAQ -- see [CLOUDDST-32701](https://issues.redhat.com/browse/CLOUDDST-32701))
- Option A: The `exclude_packages` config list handles explicit exemptions (doable in config). However, heuristic auto-detection of operand-less operators -- e.g., inspecting `spec.relatedImages` or cross-referencing `bundle_build.operand_nvrs` -- requires logic that cannot be expressed in a path-expression DSL. This breaks the pure-config model.
- Option B: `exclude_packages` in config handles explicit exemptions. Additionally, the check class can implement optional heuristic detection (inspect `relatedImages`, `operand_nvrs`) using standard Python conditional logic. Natural and testable.

---

## 7. Recommendation

**Option B (Hybrid Pluggable Python Check Framework)** is recommended.

### 7.1 Rationale

1. **The DSL trap**: Option A appears simpler for the first check but accumulates complexity.
   Every new assertion type is effectively a code change disguised as config extensibility. By
   the third or fourth assertion type, the "pure config" benefit has evaporated, and you have a
   poorly-typed, poorly-tested mini-language instead of Python code.

2. **The checks will get complex**: The Konflux announcement explicitly states this is "part of a
   broader requirement for OCP 5.0 compliance." Future checks will not all be simple field-existence
   tests. Python check classes handle this naturally.

3. **Real-world exemption complexity**: The FAQ revealed that operators without operands must be
   exemptable ([CLOUDDST-32701](https://issues.redhat.com/browse/CLOUDDST-32701)). This requires
   conditional logic -- cross-referencing config exclusion lists, CSV fields (`relatedImages`),
   and build metadata (`operand_nvrs`) -- that is straightforward in Python check classes but
   requires escape hatches in a declarative DSL.

4. **Proven art-tools patterns**: The codebase already uses class-based extensible patterns (e.g.,
   `ConcernCode` in `images_health`, `BuildDataValidator` with separate schema validators). Adding
   check classes follows existing conventions.

5. **The cost of an art-tools PR is low**: For a team that routinely merges art-tools changes,
   adding a 20-line check class is a trivial PR. The config-only benefit of Option A does not
   justify the complexity of maintaining a generic assertion engine.

6. **Config still drives enablement**: In Option B, ocp-build-data config controls *which* checks
   run, *what parameters* they use, and *what JIRA templates* they file. The check logic is code,
   but the operational control is config. This is the right separation of concerns.

7. **Testability**: Each check class gets focused unit tests with real CSV fixtures. The assertion
   engine in Option A requires testing every combination of path resolution + assertion type +
   params, which is a larger and more fragile test surface.

### 7.2 Risk Mitigation

| Risk | Mitigation |
|------|-----------|
| New checks require art-tools PRs | Each check class is <50 lines. Review is fast. Template in `CONTRIBUTING.md` or docstring. |
| Framework over-engineering | Keep the framework thin: ABC + registry + runner = ~60 lines. No plugins, no dynamic loading. |
| JIRA API availability | Batch JIRA sync after all rebases. Retry with backoff (existing `JIRAClient` has `@retry`). Failure is non-blocking. |
| False positives | Each check class can implement nuanced logic (e.g., skip if operator has exemption label). |
| Layered vs OCP differences | `group` and `group_config` are always available. Checks can branch on `group.startswith("openshift-")` if needed. |

---

## 8. Shared Implementation Details

These details apply to the recommended Option B but are largely the same for Option A.

### 8.1 OCP vs Layered Product Handling

Both OCP (`openshift-4.x`) and layered product (`logging-6.x`, `mtc-1.x`, `oadp-1.x`) groups flow
through the same `KonfluxFbcRebaser._rebase_dir()` method. The manifest check framework is
group-agnostic by default.

Key differences to handle:

| Aspect | OCP | Layered |
|--------|-----|---------|
| Group name pattern | `openshift-4.x` | `logging-6.x`, `mtc-1.x`, `oadp-1.x` |
| `group_config` availability | Yes | Yes |
| CSV structure | Standard OLM CSV | Standard OLM CSV (same) |
| JIRA labels | `art:group:openshift-4.21` | `art:group:logging-6.5` |
| Check scope | All OCP operators | All operators in the layered group |

The `manifest_checks` config in `group.yml` is per-group. This means:
- OCP groups get their checks defined in `openshift-4.x/group.yml`
- Layered groups get their checks in `logging-6.x/group.yml`, etc.
- Checks can differ per group/product if needed (e.g., OCP-only requirements)
- A check can be added to all groups simultaneously via a batch ocp-build-data PR

### 8.2 JIRA Label Convention

Labels are used for querying and deduplication, following existing art-tools patterns:

| Label | Purpose | Example |
|-------|---------|---------|
| `art:manifest-check` | Identifies all manifest compliance bugs | Fixed |
| `art:check:{check_name}` | Identifies the specific check | `art:check:network_policy_rbac` |
| `art:package:{distgit_key}` | Identifies the operator | `art:package:cluster-logging-operator` |
| `art:group:{group}` | Identifies the OCP/product group | `art:group:openshift-4.21` |

**Deduplication query**: A bug is unique per `(check_name, package_name, group)` triple. The JQL:
```
project = ART
  AND labels = "art:manifest-check"
  AND labels = "art:check:{check_name}"
  AND statusCategory != Done
```

### 8.3 ocp-build-data Validator Changes

Add a JSON Schema for the `manifest_checks` key in the group config schema:

File: `ocp-build-data-validator/validator/json_schemas/assembly_group_config.schema.json`

```json
"manifest_checks": {
  "type": "array",
  "items": {
    "type": "object",
    "required": ["name", "jira"],
    "properties": {
      "name": { "type": "string", "pattern": "^[a-z][a-z0-9_]*$" },
      "enabled": { "type": "boolean", "default": true },
      "description": { "type": "string" },
      "exclude_packages": {
        "type": "array",
        "items": { "type": "string" },
        "description": "Operator package names exempt from this check"
      },
      "params": { "type": "object" },
      "jira": {
        "type": "object",
        "required": ["project", "summary", "description", "labels"],
        "properties": {
          "project": { "type": "string" },
          "issue_type": { "type": "string", "default": "Task" },
          "summary": { "type": "string" },
          "description": { "type": "string" },
          "labels": { "type": "array", "items": { "type": "string" } },
          "components": { "type": "array", "items": { "type": "string" } }
        }
      },
      "until": { "type": "string", "format": "date" }
    }
  }
}
```

### 8.4 Testing Strategy

**Unit tests** (`doozer/tests/test_manifest_checks.py`):

1. **Check class tests**: For each check (e.g., `NetworkPolicyRbacCheck`):
   - CSV with correct RBAC -> passes
   - CSV with missing RBAC -> fails
   - CSV with wildcard verb `*` -> passes
   - CSV with `patch` instead of `update` -> passes
   - CSV with only `create` (missing `delete`) -> fails
   - Empty clusterPermissions -> fails
   - Multiple clusterPermissions entries, one matching -> passes
   - Verb superset with extras (`["create", "delete", "update", "get", "list", "watch"]`) -> passes
   - Verb superset with patch + extras (`["create", "delete", "patch", "list"]`) -> passes
   - Only read verbs (`["get", "list", "watch"]`) -> fails
   - All required + both update and patch (`["create", "delete", "update", "patch"]`) -> passes
   - Wildcard alone (`["*"]`) -> passes
   - Empty verbs list (`[]`) -> fails

2. **Runner tests**:
   - Disabled check is skipped
   - Expired check (`until` in the past) is skipped
   - Unknown check name logs warning
   - Multiple checks produce correct result list
   - Operator in `exclude_packages` list -> check result has `skipped=True`, no JIRA action
   - Operator previously excluded, now removed from list -> check runs normally

3. **JIRA sync tests** (mock JIRA client):
   - Failing check with no existing bug -> creates bug
   - Failing check with existing bug -> updates bug
   - Passing check with existing bug -> closes bug
   - Passing check with no existing bug -> no-op
   - Skipped check result (`skipped=True`) -> no JIRA bug creation or closure
   - Multiple groups scanned correctly

**Integration test** (`doozer/tests/test_manifest_checks_integration.py`):
   - End-to-end with a real CSV fixture loaded from YAML
   - Validates the full flow: config -> runner -> results -> JIRA template rendering

---

## 9. Implementation Roadmap

```mermaid
gantt
    title ART-19544 Implementation Roadmap
    dateFormat YYYY-MM-DD
    section Phase1
        Check framework and NetworkPolicy check     :a1, 2026-06-09, 3d
        Unit tests for check classes                 :a2, after a1, 2d
    section Phase2
        JIRA sync module                             :b1, after a1, 2d
        JIRA sync tests                              :b2, after b1, 1d
    section Phase3
        FBC rebase integration                       :c1, after b1, 2d
        Integration tests                            :c2, after c1, 1d
    section Phase4
        ocp-build-data schema and config             :d1, after c1, 1d
        ocp-build-data validator update              :d2, after d1, 1d
    section Phase5
        Dry-run testing against real operators       :e1, after d2, 2d
        Code review and merge                        :e2, after e1, 2d
```

**Phase 1** (3 days): Core framework
- Create `doozer/doozerlib/manifest_checks.py` with `ManifestCheck` ABC, `CheckResult`,
  `ManifestCheckRunner`, check registry, and `NetworkPolicyRbacCheck`.
- Write comprehensive unit tests.

**Phase 2** (3 days): JIRA integration
- Create `doozer/doozerlib/manifest_check_jira.py` with `sync_manifest_check_results()`,
  modeled on `images_health._sync_jira_for_label()`.
- Write JIRA sync tests with mock client.

**Phase 3** (3 days): Pipeline integration
- Add ~10 lines to `KonfluxFbcRebaser._rebase_dir()` to call the check runner.
- Add result collection and JIRA sync call to `FbcRebaseAndBuildCli.run()`.
- Integration tests.

**Phase 4** (2 days): Configuration
- Add `manifest_checks` to ocp-build-data `group.yml` for target groups.
- Update ocp-build-data-validator JSON Schema.

**Phase 5** (4 days): Validation and merge
- Dry-run against real operator CSVs to verify correct detection.
- Code review, iterate, merge.

---

## 10. Open Questions

| # | Question | Impact | Suggested Resolution |
|---|----------|--------|---------------------|
| Q1 | Should the checks also run at **bundle rebase** time (earlier detection) in addition to FBC rebase? | Low -- RBAC rules don't change between bundle and FBC rebase. | **Partially answered.** The FAQ confirms Conforma enforces at the bundle pipeline (see [C.2](#c2-amendment-conforma-violations-target-bundle-pipelines-not-fbc)), making bundle-time checking a logical future addition. Start with FBC rebase as the primary insertion point; the `evaluate()` API is stage-agnostic, so adding a bundle-time invocation is a one-line change. JIRA sync should remain batched at the FBC CLI level. |
| Q2 | Should failing checks **block** the FBC build, or only warn + file JIRA? | High -- blocking could break the pipeline for operators that are legitimately excepted. | Advisory only (warn + JIRA). Conforma handles enforcement at release time. |
| Q3 | How to handle operators that have a Conforma exception for the current version? | Medium -- we don't want to file bugs for excepted operators. | **Partially answered.** The FAQ confirms operators without operands should be exempt ([CLOUDDST-32701](https://issues.redhat.com/browse/CLOUDDST-32701) filed for a Conforma-side fix; see [C.3](#c3-amendment-operators-without-operands-must-be-exemptable)). On ART's side, `exclude_packages` per check in the config addresses this (R12). The `until` field handles time-based exceptions. Once CLOUDDST-32701 lands, the exclusion list can be trimmed via an ocp-build-data PR with no code change. |
| Q4 | Should the check runner be a standalone `doozer` CLI command (e.g., `doozer beta:manifest-check`) for ad-hoc use? | Low -- useful for debugging but not required for the core workflow. | Yes, add a thin CLI wrapper in a follow-up PR. |
| Q5 | Should the JIRA bugs be filed in `ART` project or in the operator team's project (e.g., `OCPBUGS`)? | Medium -- ART project bugs track ART work; operator team bugs track their work. | File in `ART` initially (matches existing patterns). Consider filing in the operator's project as a future enhancement via `metadata.get_jira_info()`. |
| Q6 | For layered products, are the same checks applicable, or do they have product-specific requirements? | Medium -- the Konflux announcement applies to all operator bundles. | Apply the same checks. Per-group config allows disabling checks for specific products if needed. |

---

## Appendix A: Key File Reference

| File | Role in This Feature |
|------|---------------------|
| [`doozer/doozerlib/backend/konflux_fbc.py`](art-tools/doozer/doozerlib/backend/konflux_fbc.py) | FBC rebase -- insertion point for check evaluation (line ~1160) |
| [`doozer/doozerlib/backend/konflux_olm_bundler.py`](art-tools/doozer/doozerlib/backend/konflux_olm_bundler.py) | Bundle rebase -- alternative insertion point (line ~224) |
| [`doozer/doozerlib/cli/fbc.py`](art-tools/doozer/doozerlib/cli/fbc.py) | FBC CLI -- orchestrates rebase+build, collects results |
| [`pyartcd/pyartcd/pipelines/images_health.py`](art-tools/pyartcd/pyartcd/pipelines/images_health.py) | JIRA auto-file/close pattern to follow (`_sync_jira_for_label()` at line 338) |
| [`pyartcd/pyartcd/jira_client.py`](art-tools/pyartcd/pyartcd/jira_client.py) | JIRA client with `create_issue()`, `search_issues()`, `close_task()`, `render_jira_template()` |
| [`doozer/doozerlib/image.py`](art-tools/doozer/doozerlib/image.py) | `is_olm_operator` property (line 167) |
| [`doozer/doozerlib/runtime.py`](art-tools/doozer/doozerlib/runtime.py) | `group_config` access for check definitions |
| [`ocp-build-data-validator/validator/json_schemas/`](art-tools/ocp-build-data-validator/validator/json_schemas/) | Schema validation for `manifest_checks` config |

---

## Appendix B: JIRA Ticket ART-19544 Summary

- **Key**: [ART-19544](https://redhat.atlassian.net/browse/ART-19544)
- **Title**: Implement manifest inspection at FBC rebase time to enforce required operator labels
- **Status**: Refinement (To Do)
- **Component**: long-term
- **Category**: Security & Compliance
- **Reporter**: Joep Delft
- **Created**: 2026-06-08

The ticket requests a facility that runs at FBC rebase time, reads manifest check definitions from
ocp-build-data group config, evaluates path expressions against operator manifests, auto-files JIRA
bugs for non-compliance (with label-based deduplication), and auto-closes bugs when operators become
compliant. The ticket's design section proposes Option A (pure declarative config with path
expressions). This plan evaluates both Option A and Option B (hybrid framework) and recommends
Option B for longevity and sustainability reasons.

---

## Appendix C: FAQ-Driven Amendments (June 2026)

This appendix addresses new information from the
[Konflux Announce FAQ](https://groups.google.com/a/redhat.com/g/operatorframework-pgm/c/JDE8da1VyXY)
published after the initial plan was drafted. Each subsection identifies how the FAQ answer affects
specific sections of this plan and what changes are required.

### C.1 FAQ Summary and Analysis

| # | FAQ Question (paraphrased) | Answer (paraphrased) | Impact on Plan |
|---|---------------------------|---------------------|----------------|
| F1 | Are Conforma violations on operator-bundle images or FBC images? | **On operator-bundle pipelines.** | High -- affects Section 3.3 (insertion point). See [C.2](#c2-amendment-conforma-violations-target-bundle-pipelines-not-fbc). |
| F2 | Why aren't get/list/watch required alongside create/update/delete? | The check requires a minimum subset demonstrating intent: `create`, `delete`, and `update` or `patch`. Additional verbs are fine. Wildcard `*` satisfies. | Low -- confirms existing check logic is correct. See [C.4](#c4-amendment-additional-test-cases-for-verb-flexibility). |
| F3 | Where is it stated that NP for operands is a blocker (not just "critical")? | Requirement comes from OpenShift PMs. Discuss at "Operator Portfolio Program Alignment" call. | None structural. Contextual: the mandate's authority is OpenShift PM, not Conforma team alone. |
| F4 | What about operators that have no operands? | If the operator does not manage operands, it should be exempt. **CLOUDDST-32701** filed to investigate a Conforma-side fix. | High -- requires an exemption mechanism in the check framework. See [C.3](#c3-amendment-operators-without-operands-must-be-exemptable). |
| F5 | Can the rule title be renamed for clarity? | Fair point; team will look into updating. | None -- JIRA summary text is already config-driven and can be updated independently. |

### C.2 Amendment: Conforma Violations Target Bundle Pipelines, Not FBC

**FAQ F1 clarification**: Conforma enforces the `olm.required_network_policy_rbac_for_operands`
policy against **operator-bundle pipeline images**, not FBC images.

**Affected sections**: 3.3 (Recommended Insertion Point), 4.5 / 5.6 (Integration Architecture),
10 (Open Questions Q1).

**What changes**:

The plan's recommendation to insert checks at FBC rebase time remains valid as an ART early-warning
mechanism, but the rationale in Section 3.3 should be understood with this nuance:

1. **Conforma's own enforcement** happens at the bundle pipeline, meaning an operator will be
   blocked at bundle release time -- before the FBC is even involved. ART's manifest check at
   FBC rebase is therefore a **proactive warning** that fires earlier in the development cycle
   (during stream/nightly builds) rather than a last-line-of-defense before release.

2. **Bundle rebase is now a more natural secondary insertion point.** Since Conforma itself checks
   the bundle image, running ART's pre-check at bundle rebase time (Section 3.2, line 224 of
   `konflux_olm_bundler.py`) would align with where the enforcement actually occurs. The CSV is
   already parsed at that point and the structure is identical to what Conforma will later
   evaluate.

3. **Recommended approach update**: The check framework should be designed so the
   `ManifestCheckRunner.evaluate()` call can be invoked from **either** `KonfluxFbcRebaser._rebase_dir()`
   or `KonfluxOlmBundleRebaser._rebase_dir()` (or both). The runner is stateless and takes a
   parsed CSV dict -- it does not depend on which stage calls it. For the initial implementation,
   keep FBC rebase as the primary insertion point (where JIRA sync is batched), but structure the
   code so adding a bundle-time invocation later is a one-line change.

4. **Open Question Q1 is now partially answered**: "Should checks also run at bundle rebase
   time?" -- the FAQ confirms that Conforma targets bundles, so yes, bundle-time checking is a
   logical future addition. However, JIRA sync should still be batched at the FBC CLI level to
   avoid filing bugs during every bundle build in isolation.

**No change to the core architecture** of either Option A or B is required. The `evaluate()` API
accepts a parsed CSV dict regardless of where that dict was obtained.

### C.3 Amendment: Operators Without Operands Must Be Exemptable

**FAQ F4 clarification**: Operators that do not manage operands (and therefore have no reason to
manage NetworkPolicies on behalf of operands) should be exempt from this check. The upstream
Conforma team has filed **CLOUDDST-32701** to investigate a Conforma-side fix, but it is not yet
resolved.

**Affected sections**: 5.3 / 5.4 (Check Framework Design, NetworkPolicy RBAC Check),
8.4 (Testing Strategy), 10 (Open Questions Q3).

**What changes**:

1. **Per-operator exclusion list in config**. The `manifest_checks` config schema should support
   an `exclude_packages` field per check, allowing specific operators to be exempted:

   ```yaml
   manifest_checks:
     - name: network_policy_rbac
       enabled: true
       exclude_packages:
         - "some-operator-without-operands"
         - "another-exempt-operator"
       params: ...
   ```

   The `ManifestCheckRunner` skips evaluation for packages in this list. This is straightforward
   to implement in both Option A and B.

2. **Heuristic detection of operand-less operators** (Option B advantage). In Option B, the
   `NetworkPolicyRbacCheck` class could optionally detect whether the operator has operands by
   inspecting `spec.relatedImages` or checking whether `bundle_build.operand_nvrs` is empty.
   If the operator declares no operand images, the check could auto-skip and log the reason.
   This is harder to express in Option A's declarative config since it requires cross-referencing
   CSV fields with build metadata.

3. **New `CheckResult` field**: Add an optional `skipped` boolean (or use a tri-state `passed` /
   `failed` / `skipped`) to distinguish "check not applicable" from "check passed." Skipped
   results should not trigger JIRA bug creation or closure.

4. **Additional test cases** for Section 8.4:
   - Operator in `exclude_packages` list -> check is skipped, no JIRA action
   - Operator with empty `relatedImages` and no `operand_nvrs` -> check is skipped (if heuristic is enabled)
   - Operator previously excluded, now removed from list -> check runs, may file bug

5. **Schema update** for Section 8.3: Add `exclude_packages` to the `manifest_checks` item schema:

   ```json
   "exclude_packages": {
     "type": "array",
     "items": { "type": "string" },
     "description": "List of operator package names exempt from this check"
   }
   ```

6. **Interaction with CLOUDDST-32701**: Once the upstream Conforma fix lands, the
   `exclude_packages` list can be trimmed. The config-driven approach means no code change is
   needed to add or remove exemptions -- just an ocp-build-data PR. If Conforma introduces its
   own exemption annotation (e.g., a CSV annotation like
   `operators.openshift.io/no-operand-networkpolicy`), the check class in Option B can be
   updated to honor that annotation.

**This amendment strengthens the recommendation for Option B.** The "no operands" exemption
requires conditional logic (check `relatedImages`, check `operand_nvrs`, cross-reference config
exclusion list) that is natural in Python but awkward in a declarative path-expression DSL.

### C.4 Amendment: Additional Test Cases for Verb Flexibility

**FAQ F2 clarification**: The check requires the minimum subset `{create, delete}` plus at least
one of `{update, patch}`. Additional verbs like `get`, `list`, `watch` are welcome but not required.
A wildcard `*` satisfies everything.

**Affected sections**: 5.4 (Built-in Check: NetworkPolicy RBAC), 8.4 (Testing Strategy).

**What changes**:

The existing check logic and test plan in Sections 5.4 and 8.4 are confirmed correct. The FAQ
adds explicit clarity that the following additional test cases should be included:

| Test Case | CSV Verbs | Expected Result |
|-----------|-----------|-----------------|
| Superset with extras | `["create", "delete", "update", "get", "list", "watch"]` | Pass |
| Superset with patch + extras | `["create", "delete", "patch", "list"]` | Pass |
| Only read verbs | `["get", "list", "watch"]` | Fail |
| All required + both update and patch | `["create", "delete", "update", "patch"]` | Pass |
| Wildcard alone | `["*"]` | Pass |
| Empty verbs list | `[]` | Fail |

These cases are additive to the existing test plan in Section 8.4 and do not change any structural
aspects of the implementation.

### C.5 Net Impact on Option A vs Option B Recommendation

The FAQ amendments **reinforce the recommendation for Option B** (Hybrid Pluggable Python Check
Framework). Specifically:

| FAQ-Driven Change | Impact on Option A | Impact on Option B |
|-------------------|--------------------|--------------------|
| Bundle pipeline as Conforma target (C.2) | No impact -- path expression engine is stage-agnostic | No impact -- `evaluate()` is stage-agnostic |
| Operand-less operator exemption (C.3) | Requires new assertion type or escape hatch for cross-field/cross-source logic. Breaks the pure-config model. | Natural: check class can inspect `relatedImages`, `operand_nvrs`, and `exclude_packages`. Standard Python conditional logic. |
| Verb flexibility confirmation (C.4) | No impact -- assertion params already express this | No impact -- check logic already handles this |

The "no operands" exemption case (C.3) is the strongest new argument for Option B. It demonstrates
exactly the kind of nuanced, context-dependent logic that will recur as new compliance requirements
arrive -- logic that is straightforward in Python but requires DSL escape hatches in Option A.
