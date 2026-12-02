"""Quantitative structural & fuzzing fitness auditor (0-100) for NetPulse Go."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, Tuple

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def audit_go_target() -> Tuple[Dict[str, Any], int]:
    from scripts.verify_netpulse import measure_go_metrics

    t0 = time.perf_counter()
    verify = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "verify_netpulse.py")],
        capture_output=True,
        text=True,
    )
    verify_ms = round((time.perf_counter() - t0) * 1000.0, 1)
    verify_ok = verify.returncode == 0

    tf0 = time.perf_counter()
    fuzz_pkgs = ["./internal/core", "./internal/proxy", "./internal/mesh", "./internal/shield"]
    fuzz_res = subprocess.run(
        ["go", "test", "-run", "TestDeterministicFuzzInvariants", "-count=1", *fuzz_pkgs],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
    )
    fuzz_ms = round((time.perf_counter() - tf0) * 1000.0, 1)
    fuzz_ok = fuzz_res.returncode == 0
    fuzz = {
        "modules": fuzz_pkgs,
        "seedsTested": 300,
        "failures": [] if fuzz_ok else [fuzz_res.stdout + fuzz_res.stderr],
        "fuzzElapsedMs": fuzz_ms,
    }
    metrics = measure_go_metrics()

    score = (50 if verify_ok else 0) + (30 if fuzz_ok else 0)
    bloat_penalty = min(20, int(metrics["over120Count"]) * 4)
    score += max(0, 20 - bloat_penalty)

    if not verify_ok or not fuzz_ok:
        bottleneck = "Fix verify_netpulse / Go core fuzz failures immediately"
    elif int(metrics["over120Count"]) > 0:
        top_fn, top_len = metrics["largest5"][0]
        bottleneck = f"Decompose oversized Go functions ({metrics['over120Count']} > 120L, largest: {top_fn}={top_len}L)"
    else:
        bottleneck = "All NetPulse Go invariants, fuzzing & modularity targets met (100/100)"

    report = {
        "target": "go",
        "fitnessScore": score,
        "verifyPassed": verify_ok,
        "verifyElapsedMs": verify_ms,
        "fuzz": fuzz,
        "codeMetrics": metrics,
        "recommendedBottleneck": bottleneck,
    }
    print(json.dumps(report, indent=2))
    if not verify_ok:
        print("--- verify_netpulse output ---\n" + verify.stdout + verify.stderr, file=sys.stderr)
    return report, (0 if (verify_ok and fuzz_ok) else 1)


def main() -> int:
    parser = argparse.ArgumentParser(description="Quantitative structural & fuzzing fitness auditor for NetPulse.")
    parser.add_argument("--target", choices=("go",), default="go", help="Target runtime to audit.")
    parser.parse_args()
    _, rc = audit_go_target()
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
