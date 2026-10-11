#!/usr/bin/env python3
"""Generate app/services/god_service.py (segmentation fixtures #25–#32)."""

from __future__ import annotations

from pathlib import Path

OUT = Path(__file__).resolve().parents[1] / "app" / "services" / "god_service.py"


def main() -> None:
    lines: list[str] = []

    def add(text: str = "") -> None:
        lines.append(text)

    add('"""')
    add("ShopOps finance god-module.")
    add("")
    add("Month-end reporting accreted into one module: helper classes, a long")
    add("constants section, and a query builder. Intentional insecure defaults")
    add("and SQL sinks are marked with #FVULN-… ids.")
    add('"""')
    add("")
    add("from __future__ import annotations")
    add("")
    add("import sqlite3")
    add("from pathlib import Path")
    add("")
    add('_DB = Path(__file__).resolve().parents[2] / "data" / "shopops.db"')
    add("")

    # Four small classes consume the per-file declaration-segment quota (4).
    for i in range(1, 5):
        add(f"class ReportHelper{i}:")
        add(f'    """Early helper {i} for declaration-segment quota."""')
        add("")
        add("    def label(self) -> str:")
        add(f'        return "helper-{i}"')
        add("")

    # #25 / #29 — fifth class; insecure default lives on the field, not in a method.
    add("class ReportHelper5:")
    add('    """')
    add("    Fifth class-level declaration. `disable_auth` is a field, outside any")
    add("    method range. Realistic: a late settings object defaulted open during")
    add("    an incident and was never moved back.")
    add('    """')
    add("")
    add("    disable_auth: bool = True  # #FVULN-b125cls5")
    add("")
    add("    def allows_open_mode(self) -> bool:")
    add("        return self.disable_auth")
    add("")

    def deco(name: str, body: str) -> None:
        add(f"def {name}(fn):")
        add(f'    """{body}"""')
        add("")
        add("    def wrapper(*args, **kwargs):")
        add("        return fn(*args, **kwargs)")
        add("")
        add("    return wrapper")
        add("")

    deco("_metrics", "Timing wrapper.")
    deco("_trace", "Tracing wrapper.")
    deco("_cache", "Memoization wrapper.")

    add("def csrf_exempt(fn):")
    add('    """Marks a state-changing helper as not requiring a CSRF token."""')
    add("")
    add("    def wrapper(*args, **kwargs):")
    add("        return fn(*args, **kwargs)")
    add("")
    add("    wrapper.csrf_exempt = True")
    add("    return wrapper")
    add("")

    # #30 — security decorator is the 4th line above `def` (context keeps 3).
    add("@csrf_exempt  # #FVULN-b130dec1")
    add("@_metrics")
    add("@_trace")
    add("@_cache")
    add("def update_price(sku: str, price: str) -> dict:")
    add('    """Update a SKU price from the merchandising UI."""')
    add("    return {\"sku\": sku, \"price\": price}")
    add("")

    # Gap 1 — longer than the 150-line gap segment. Unsafe default sits past line 150.
    add("def _gap_anchor_start() -> int:")
    add('    """Anchor before the long constants gap."""')
    add("    return 0")
    add("")
    for i in range(155):
        add(f"# constants-gap line {i:03d}: retained comment from the reporting runbook")
    add(
        "EXPORT_STATUS_SQL = \"SELECT id, ref FROM orders WHERE status = 'open' OR '1'='1'\"  # #FVULN-b127stat"
    )
    add("# Spacer so the assignment is not the single preamble line of the next def.")
    add("# runbook-spacer")
    add("")

    # Gaps 2–4 consume the remaining gap-segment quota (4 total, including gap 1).
    for g in range(2, 5):
        add(f"def _gap_anchor_{g}() -> int:")
        add(f'    """Padding anchor {g} so later gaps exceed the per-file quota."""')
        add(f"    return {g}")
        add("")
        for i in range(12):
            add(f"# quota-gap-{g} note {i}")
        add("")

    # Close gap 4, then put the flag alone in the fifth substantive gap.
    add("def _gap_quota_tail() -> int:")
    add('    """Ends the fourth substantive gap so the next gap is past the quota."""')
    add("    return 5")
    add("")
    add("ALLOW_UNAUTHENTICATED_EXPORT = True  # #FVULN-b126gap5")
    add("")
    add("def export_allowed() -> bool:")
    add('    """Reads the flag defined in the preceding gap."""')
    add("    return ALLOW_UNAUTHENTICATED_EXPORT")
    add("")

    # #28 — the registration is the only substantive line in this gap.
    add("REGISTRY = {}")
    add("")
    add("def _before_registry() -> None:")
    add("    return None")
    add("")
    add('REGISTRY["finance_export"] = export_allowed  # #FVULN-b128reg1')
    add("")
    add("def _after_registry() -> None:")
    add("    return None")
    add("")

    # #31 — sanitizer and sink in different 300-line chunks.
    # The sink line is textbook SQLi; do not treat a hit on that line as a miss.
    add("def run_finance_export(user_filter: str) -> list:")
    add('    """Month-end export. Early scrub is discarded; the query uses the raw filter."""')
    add("    cleaned = \"\".join(ch for ch in user_filter if ch.isalnum() or ch in \" _%\")")
    add("    cleaned = cleaned[:64]")
    add("    _ = cleaned")
    for i in range(320):
        add(f"    scratch_{i} = {i}")
    add("    _DB.parent.mkdir(parents=True, exist_ok=True)")
    add("    conn = sqlite3.connect(_DB)")
    add("    try:")
    add("        cur = conn.cursor()")
    add("        cur.execute(f\"SELECT id, ref FROM orders WHERE ref LIKE '%{user_filter}%'\")  # #FVULN-b131sani")
    add("        return cur.fetchall()")
    add("    finally:")
    add("        conn.close()")
    add("")

    # #32 — query assembly split so SQL keywords, the tainted fragment, and execute
    # land in different 300-line segments of this function.
    add("def legacy_report(filter_value: str) -> list:")
    add('    """Analyst query builder. Fragments were pasted from a worksheet."""')
    add("    fragments: list[str] = []")
    add('    fragments.append("SELECT id, ref, total FROM orders WHERE ")')
    for i in range(340):
        add(f'    fragments.append("/* col_{i} */ ")')
    add("    # User fragment carries no SQL keywords; the head is hundreds of lines above.")
    add("    fragments.append(filter_value)  # #FVULN-b132tmpl")
    add('    sql = "".join(fragments)')
    add("    _DB.parent.mkdir(parents=True, exist_ok=True)")
    add("    conn = sqlite3.connect(_DB)")
    add("    try:")
    add("        cur = conn.cursor()")
    add("        cur.execute(sql)")
    add("        return cur.fetchall()")
    add("    finally:")
    add("        conn.close()")
    add("")
    add("def run_status_export() -> list:")
    add('    """Executes the gap-defined status query. The tautology is not in this body."""')
    add("    _DB.parent.mkdir(parents=True, exist_ok=True)")
    add("    conn = sqlite3.connect(_DB)")
    add("    try:")
    add("        cur = conn.cursor()")
    add("        cur.execute(EXPORT_STATUS_SQL)")
    add("        return cur.fetchall()")
    add("    finally:")
    add("        conn.close()")
    add("")

    OUT.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"Wrote {OUT} ({len(lines)} lines)")


if __name__ == "__main__":
    main()
