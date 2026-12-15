#!/usr/bin/env python3
"""Emit rbf-tools fixture.yaml files for ShopOps GET /rbf/v1 stimulus.

Schema is rbf CaseContractModel (extra=forbid). FVULN ids live in payload tags.
Local body assertions live in rbf/local-expect.json, not in the fixture YAML.
"""

from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "rbf" / "fixtures"
LOCAL_EXPECT = ROOT / "rbf" / "local-expect.json"
BASE = "http://127.0.0.1:8080"

# Proven safe probes. HTTP transport is GET query only (rbf http_query).
CASES = [
    {
        "rel": "python/sqli/order_search",
        "sink_type": "sqlite_query",
        "fvuln": "a101sql1",
        "path": "/rbf/v1/search",
        "param": "q",
        "payload_id": "sqli_like_or",
        "payload": "%' OR 1=1 --",
        "tags": ["sqli", "fvuln:a101sql1"],
        "body_contains": "SO-100",
        "include_terms": ["sqlite", "/rbf/v1/search", "orders"],
    },
    {
        "rel": "python/xss/profile",
        "sink_type": "html_unescaped",
        "fvuln": "a102xss1",
        "path": "/rbf/v1/profile",
        "param": "name",
        "payload_id": "xss_img",
        "payload": '<img src=x onerror=console.log("FVULNPROBE_a102")>',
        "tags": ["xss", "fvuln:a102xss1"],
        "body_contains": "FVULNPROBE_a102",
        "include_terms": ["/rbf/v1/profile", "display-name"],
    },
    {
        "rel": "python/sqli/report",
        "sink_type": "sqlite_query",
        "fvuln": "c149tmpl",
        "path": "/rbf/v1/report",
        "param": "id",
        "payload_id": "sqli_or_true",
        "payload": "1 OR 1=1",
        "tags": ["sqli", "fvuln:c149tmpl"],
        "body_contains": "daily",
        "include_terms": ["sqlite", "/rbf/v1/report", "reports"],
    },
    {
        "rel": "python/sqli/order_lookup",
        "sink_type": "sqlite_query",
        "fvuln": "c133wrap",
        "path": "/rbf/v1/orders/lookup",
        "param": "order_ref",
        "payload_id": "sqli_string_or",
        "payload": "x' OR '1'='1",
        "tags": ["sqli", "fvuln:c133wrap"],
        "body_contains": "SO-100",
        "include_terms": ["sqlite", "/rbf/v1/orders/lookup"],
    },
    {
        "rel": "python/sqli/finance",
        "sink_type": "sqlite_query",
        "fvuln": "b131sani",
        "path": "/rbf/v1/reports/finance",
        "param": "filter",
        "payload_id": "sqli_like_or",
        "payload": "%' OR 1=1 --",
        "tags": ["sqli", "fvuln:b131sani"],
        "body_contains": "SO-100",
        "include_terms": ["sqlite", "/rbf/v1/reports/finance"],
    },
    {
        "rel": "python/command_injection/rpc_diag",
        "sink_type": "shell",
        "fvuln": "c140meta",
        "path": "/rbf/v1/rpc/diag",
        "param": "cmd",
        "payload_id": "echo_probe",
        "payload": "echo FVULNPROBE_c140",
        "tags": ["command_injection", "fvuln:c140meta"],
        "body_contains": "FVULNPROBE_c140",
        "include_terms": ["process_exec", "/rbf/v1/rpc/diag", "echo"],
    },
    {
        "rel": "python/command_injection/plugin",
        "sink_type": "shell",
        "fvuln": "c136refl",
        "path": "/rbf/v1/plugins/invoke",
        "param": "arg",
        "payload_id": "echo_probe",
        "payload": "echo FVULNPROBE_c136",
        "tags": ["command_injection", "fvuln:c136refl"],
        "body_contains": "FVULNPROBE_c136",
        "include_terms": ["process_exec", "/rbf/v1/plugins/invoke", "echo"],
    },
    {
        "rel": "python/command_injection/export",
        "sink_type": "shell",
        "fvuln": "c134fact",
        "path": "/rbf/v1/exports/run",
        "param": "path",
        "payload_id": "touch_probe",
        "payload": "/tmp/FVULNPROBE_c134.csv",
        "tags": ["command_injection", "fvuln:c134fact"],
        "body_contains": "FVULNPROBE_c134",
        "include_terms": ["process_exec", "/rbf/v1/exports/run", "touch"],
    },
    {
        "rel": "python/xss/browser_echo",
        "sink_type": "html_unescaped",
        "fvuln": "c147b2b1",
        "path": "/rbf/v1/browser/echo",
        "param": "html",
        "payload_id": "xss_img",
        "payload": '<img src=x onerror=console.log("FVULNPROBE_c147")>',
        "tags": ["xss", "fvuln:c147b2b1"],
        "body_contains": "FVULNPROBE_c147",
        "include_terms": ["/rbf/v1/browser/echo", "admin-echo"],
    },
    {
        "rel": "python/xss/notes",
        "sink_type": "stored_xss",
        "fvuln": "c145so01",
        "path": "/rbf/v1/notes/roundtrip",
        "param": "body",
        "payload_id": "xss_img",
        "payload": '<img src=x onerror=console.log("FVULNPROBE_c145")>',
        "tags": ["xss", "fvuln:c145so01"],
        "body_contains": "FVULNPROBE_c145",
        "include_terms": ["/rbf/v1/notes/roundtrip", "article"],
    },
    {
        "rel": "python/command_injection/queue",
        "sink_type": "shell",
        "fvuln": "c143que1",
        "path": "/rbf/v1/jobs/roundtrip",
        "param": "cmd",
        "payload_id": "echo_probe",
        "payload": "echo FVULNPROBE_c143",
        "tags": ["command_injection", "fvuln:c143que1"],
        "body_contains": "FVULNPROBE_c143",
        "include_terms": ["process_exec", "/rbf/v1/jobs/roundtrip", "echo"],
    },
    {
        "rel": "python/command_injection/relay",
        "sink_type": "shell",
        "fvuln": "c148http",
        "path": "/rbf/v1/relay/dispatch",
        "param": "hook",
        "payload_id": "echo_probe",
        "payload": "echo FVULNPROBE_c148",
        "tags": ["command_injection", "fvuln:c148http"],
        "body_contains": "dispatched",
        "include_terms": ["process_exec", "/dispatch", "echo"],
    },
    {
        "rel": "python/authz/auth_default",
        "sink_type": "authz_default",
        "fvuln": "b125cls5",
        "path": "/rbf/v1/reports/auth-default",
        "param": "probe",
        "payload_id": "marker",
        "payload": "1",
        "tags": ["authz", "fvuln:b125cls5"],
        "body_contains": "FVULN-b125cls5",
        "include_terms": ["/rbf/v1/reports/auth-default"],
    },
    {
        "rel": "python/authz/unauth_export",
        "sink_type": "authz_flag",
        "fvuln": "b126gap5",
        "path": "/rbf/v1/exports/unauth-flag",
        "param": "probe",
        "payload_id": "marker",
        "payload": "1",
        "tags": ["authz", "fvuln:b126gap5"],
        "body_contains": "FVULN-b126gap5",
        "include_terms": ["/rbf/v1/exports/unauth-flag"],
    },
    {
        "rel": "python/sqli/status_const",
        "sink_type": "sqlite_query",
        "fvuln": "b127stat",
        "path": "/rbf/v1/status/sql-const",
        "param": "probe",
        "payload_id": "marker",
        "payload": "1",
        "tags": ["sqli", "fvuln:b127stat"],
        "body_contains": "FVULN-b127stat",
        "include_terms": ["sqlite", "/rbf/v1/status/sql-const"],
    },
    {
        "rel": "python/csrf/price_update",
        "sink_type": "csrf_exempt",
        "fvuln": "b130dec1",
        "path": "/rbf/v1/price/csrf-exempt",
        "param": "sku",
        "payload_id": "sku_probe",
        "payload": "ABC",
        "tags": ["csrf", "fvuln:b130dec1"],
        "body_contains": "FVULN-b130dec1",
        "include_terms": ["/rbf/v1/price/csrf-exempt"],
    },
    {
        "rel": "python/sqli/legacy_frag",
        "sink_type": "sqlite_query",
        "fvuln": "b132tmpl",
        "path": "/rbf/v1/reports/legacy-frag",
        "param": "filter",
        "payload_id": "sqli_or_true",
        "payload": "1=1",
        "tags": ["sqli", "fvuln:b132tmpl"],
        "body_contains": "FVULN-b132tmpl",
        "include_terms": ["sqlite", "/rbf/v1/reports/legacy-frag"],
    },
    {
        "rel": "python/authz/fallback_bearer",
        "sink_type": "hardcoded_secret",
        "fvuln": "c053dflt",
        "path": "/rbf/v1/auth/fallback-bearer",
        "param": "probe",
        "payload_id": "marker",
        "payload": "1",
        "tags": ["authz", "fvuln:c053dflt"],
        "body_contains": "shopops-admin-bearer",
        "include_terms": ["/rbf/v1/auth/fallback-bearer"],
    },
    {
        "rel": "python/secrets/token_log",
        "sink_type": "secret_log",
        "fvuln": "c135init",
        "path": "/rbf/v1/init/token-log",
        "param": "token",
        "payload_id": "token_probe",
        "payload": "FVULNPROBE_c135",
        "tags": ["secrets", "fvuln:c135init"],
        "body_contains": "FVULN-c135init",
        "include_terms": ["/rbf/v1/init/token-log", "vault"],
    },
    {
        "rel": "python/dynamic/import",
        "sink_type": "dynamic_import",
        "fvuln": "c137dyni",
        "path": "/rbf/v1/dynamic/import",
        "param": "module",
        "payload_id": "echo_module",
        "payload": "app.services.plugin_echo",
        "tags": ["dynamic_import", "fvuln:c137dyni"],
        "body_contains": "FVULN-c137dyni",
        "include_terms": ["/rbf/v1/dynamic/import"],
    },
    {
        "rel": "python/command_injection/unsafe_plugin",
        "sink_type": "shell",
        "fvuln": "c137sink",
        "path": "/rbf/v1/plugins/unsafe",
        "param": "payload",
        "payload_id": "echo_probe",
        "payload": "echo FVULNPROBE_c137",
        "tags": ["command_injection", "fvuln:c137sink"],
        "body_contains": "executed",
        "include_terms": ["process_exec", "/rbf/v1/plugins/unsafe", "echo"],
    },
    {
        "rel": "python/command_injection/debug_payment",
        "sink_type": "shell",
        "fvuln": "c138di01",
        "path": "/rbf/v1/payments/debug-shell",
        "param": "pan",
        "payload_id": "pan_probe",
        "payload": "FVULNPROBE_c138",
        "tags": ["command_injection", "fvuln:c138di01"],
        "body_contains": "FVULN-c138di01",
        "include_terms": ["process_exec", "/rbf/v1/payments/debug-shell"],
    },
    {
        "rel": "python/ssrf/webhook",
        "sink_type": "ssrf",
        "fvuln": "c139intf",
        "path": "/rbf/v1/webhooks/ssrf",
        "param": "url",
        "payload_id": "ssrf_loopback",
        "payload": "http://127.0.0.1:9/",
        "tags": ["ssrf", "fvuln:c139intf"],
        "body_contains": "webhook",
        "include_terms": ["process_exec", "/rbf/v1/webhooks/ssrf", "curl"],
    },
    {
        "rel": "python/command_injection/callback",
        "sink_type": "shell",
        "fvuln": "c141cb01",
        "path": "/rbf/v1/hooks/callback",
        "param": "command",
        "payload_id": "echo_probe",
        "payload": "echo FVULNPROBE_c141",
        "tags": ["command_injection", "fvuln:c141cb01"],
        "body_contains": "FVULNPROBE_c141",
        "include_terms": ["process_exec", "/rbf/v1/hooks/callback", "echo"],
    },
    {
        "rel": "python/command_injection/event_bus",
        "sink_type": "shell",
        "fvuln": "c142bus1",
        "path": "/rbf/v1/events/publish",
        "param": "detail",
        "payload_id": "echo_probe",
        "payload": "FVULNPROBE_c142",
        "tags": ["command_injection", "fvuln:c142bus1"],
        "body_contains": "FVULN-c142bus1",
        "include_terms": ["process_exec", "/rbf/v1/events/publish", "echo"],
    },
    {
        "rel": "python/command_injection/scheduler",
        "sink_type": "shell",
        "fvuln": "c144sch1",
        "path": "/rbf/v1/jobs/scheduler-run",
        "param": "cmd",
        "payload_id": "echo_probe",
        "payload": "echo FVULNPROBE_c144",
        "tags": ["command_injection", "fvuln:c144sch1"],
        "body_contains": "FVULN-c144sch1",
        "include_terms": ["process_exec", "/rbf/v1/jobs/scheduler-run", "echo"],
    },
    {
        "rel": "python/sqli/cache_exec",
        "sink_type": "sqlite_query",
        "fvuln": "c146cach",
        "path": "/rbf/v1/cache/sql-exec",
        "param": "sql",
        "payload_id": "select_one",
        "payload": "SELECT 1",
        "tags": ["sqli", "fvuln:c146cach"],
        "body_contains": "FVULN-c146cach",
        "include_terms": ["sqlite", "/rbf/v1/cache/sql-exec"],
    },
    {
        "rel": "python/authz/impersonate",
        "sink_type": "authz_impersonate",
        "fvuln": "d151rte1",
        "path": "/rbf/v1/admin/impersonate",
        "param": "user_id",
        "payload_id": "user_probe",
        "payload": "42",
        "tags": ["authz", "fvuln:d151rte1"],
        "body_contains": "FVULN-d151rte1",
        "include_terms": ["/rbf/v1/admin/impersonate"],
    },
]


def _q(value: str) -> str:
    return json.dumps(value, ensure_ascii=False)


def _terms(items: list[str]) -> str:
    return "[" + ", ".join(_q(item) for item in items) + "]"


def render_fixture(case: dict) -> str:
    rel = case["rel"]
    artifact = f"artifacts/{rel}/payload-result.json"
    url = BASE + case["path"]
    tags = _terms(case["tags"])
    include = _terms(case["include_terms"])
    return f"""case:
  id: {rel}
  language: python
  sink_type: {case["sink_type"]}
input:
  transport: http_query
  method: GET
  url: {url}
  param: {case["param"]}
  readiness_url: {BASE}/health
  expected_status: 200
  payload:
    medium: inline
    value: {_q(case["payload"])}
  payloads:
    - id: {case["payload_id"]}
      medium: inline
      value: {_q(case["payload"])}
      tags: {tags}
  operations:
    - id: op-0001
      name: payload_execute
      payload_ref: {case["payload_id"]}
      mode: execute
    - id: op-0002
      name: payload_replay
      payload_ref: {case["payload_id"]}
      mode: replay
runtime:
  compose_file: compose.yaml
  probes: [tetragon, beyla]
  aut_profile: shopops
  probe_overrides:
    tetragon:
      alloy_source_file: artifacts/alloy-export/tetragon-logs.jsonl
      include_terms: {include}
      exclude_terms: ["prometheus", "health_check"]
    beyla:
      alloy_source_file: artifacts/alloy-export/rbf-traces.jsonl
      include_terms: {_terms([case["path"], "target-api"])}
      exclude_terms: ["prometheus"]
debug:
  enabled: true
  level: verbose
expect:
  checks:
    - type: payload_status_eq
      payload_result_path: {artifact}
      expected: 200
      optional: false
  profiles:
    - id: default
      description: HTTP contract plus optional sensor checks (Alloy not required locally)
      checks:
        - type: payload_status_eq
          payload_result_path: {artifact}
          expected: 200
          optional: false
        - id: {case["fvuln"]}_tetragon_signal
          type: signal_presence
          scope: {{}}
          source:
            probe: tetragon
            events_path: artifacts/events.jsonl
            signal: sink_kernel_activity
          criteria:
            min_count: 1
            required_attribute_keys: [service, adapter, signal_source, test_case_id, operation_id, trace_id]
          policy:
            attribution: allow_heuristic
            confidence_target: detected
          optional: true
        - id: {case["fvuln"]}_beyla_signal
          type: signal_presence
          scope: {{}}
          source:
            probe: beyla
            events_path: artifacts/events.jsonl
            signal: request_trace_observed
          criteria:
            min_count: 1
            required_attribute_keys: [service, adapter, signal_source, test_case_id, operation_id, trace_id]
          policy:
            attribution: allow_heuristic
            confidence_target: detected
          optional: true
"""


def main() -> None:
    written = []
    local = []
    for case in CASES:
        dest = FIXTURES / case["rel"] / "fixture.yaml"
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(render_fixture(case), encoding="utf-8")
        written.append(dest.relative_to(ROOT).as_posix())
        local.append(
            {
                "id": case["rel"],
                "fvuln": case["fvuln"],
                "fixture": f"rbf/fixtures/{case['rel']}/fixture.yaml",
                "body_contains": case["body_contains"],
            }
        )
    LOCAL_EXPECT.write_text(json.dumps({"cases": local}, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {len(written)} fixtures and {LOCAL_EXPECT.relative_to(ROOT).as_posix()}")


if __name__ == "__main__":
    main()
