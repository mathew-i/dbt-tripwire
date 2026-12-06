"""Print a tripwire JSON report as a GitHub Actions job summary (markdown).

Usage: python ci/job_summary.py reports/tripwire-report.json >> "$GITHUB_STEP_SUMMARY"
"""

import json
import sys
from pathlib import Path


def main(path: str, title: str = "tripwire") -> None:
    report_path = Path(path)
    if not report_path.exists():
        return
    r = json.loads(report_path.read_text())
    s = r["summary"]
    print(f"### {title}")
    selection = r.get("selection")
    if selection:
        flags = []
        for key in ("select", "exclude"):
            if selection.get(key):
                flags.append(f"--{key} {' '.join(selection[key])}")
        if selection.get("selector"):
            flags.append(f"--selector {selection['selector']}")
        print(
            f"scope: {selection['selected_models']} of {selection['total_models']} models"
            f" (`{' '.join(flags)}`)"
        )
        if selection["selected_models"] == 0:
            print()
            print("Nothing to scan: no model in the selection.")
            return
    print(f"{s['findings']} findings, {s['failing']} failing (fail on: {', '.join(r['fail_on'])})")
    print(f"runtime: {r['runtime_seconds']} s")
    print()
    print("| status | findings |")
    print("| --- | --- |")
    for status, n in s["by_status"].items():
        print(f"| {status} | {n} |")


if __name__ == "__main__":
    main(*sys.argv[1:])
