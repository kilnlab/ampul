#!/usr/bin/env python3
"""AI Coding Agent Tree-Search Demo using ampul's Python SDK.

Demonstrates how an AI agent explores competing bug-fix hypotheses inside a single
portable `.amp` hardware-isolated MicroVM:
  1. Reproduces a failing test on `main` (warm MicroVM).
  2. Forks two zero-copy branches (`hypothesis-a`, `hypothesis-b`) in < 1 ms each.
  3. Tests Hypothesis A (fails) and Hypothesis B (passes) inside isolated MicroVMs.
  4. Merges the winning branch back into `main` via 3-way LCA merge and inspects diff.
"""

from __future__ import annotations

import os
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "sdks" / "python"))

from ampul import AmpulSandbox  # noqa: E402


def find_ampul_bin() -> str:
    if env_bin := os.environ.get("AMPUL_BIN"):
        return env_bin
    cands = [ROOT / rel for rel in ("target/release/ampul", "target/debug/ampul")]
    existing = [c for c in cands if c.is_file()]
    if existing:
        existing.sort(key=lambda p: p.stat().st_mtime, reverse=True)
        return str(existing[0])
    return "ampul"


def main() -> None:
    ampul_bin = find_ampul_bin()
    with tempfile.TemporaryDirectory(prefix="ampul-tree-search-") as tmp:
        amp_path = Path(tmp) / "agent_bug.amp"
        t_total = time.perf_counter()

        with AmpulSandbox(amp_path, image="alpine:3.21", ampul_bin=ampul_bin) as sb:
            # 1. Seed a tiny buggy script + unit test on `main`.
            r_seed = sb.exec(
                """
                mkdir -p /workspace
                cat <<'EOF' > /workspace/calc.sh
#!/bin/sh
# Bug: subtracts instead of adding
echo $(( $1 - $2 ))
EOF
                chmod +x /workspace/calc.sh
                cat <<'EOF' > /workspace/test.sh
#!/bin/sh
set -e
[ "$(/workspace/calc.sh 2 3)" = "5" ]
[ "$(/workspace/calc.sh 10 15)" = "25" ]
echo "ALL TESTS PASSED"
EOF
                chmod +x /workspace/test.sh
                """,
                note="seed buggy project",
            )
            assert r_seed.exit_code == 0

            # Reproduce failure in the same warm MicroVM (~5 ms).
            r_repro = sb.exec("/workspace/test.sh", note="reproduce failure")
            print(f"[main] repro exit={r_repro.exit_code} ({r_repro.duration_ms} ms)")
            assert r_repro.exit_code != 0

            # 2. Agent Tree-Search: evaluate two competing hypotheses from `main`.
            hypotheses = [
                ("hypothesis-a", "echo $(( $1 * $2 ))", "wrong operator (*)"),
                ("hypothesis-b", "echo $(( $1 + $2 ))", "correct operator (+)"),
            ]
            winner: str | None = None

            for branch, body, desc in hypotheses:
                t_fork = time.perf_counter()
                sb.fork(branch, from_ref="main", checkout=True)
                fork_ms = (time.perf_counter() - t_fork) * 1000.0

                sb.exec(
                    f"printf '#!/bin/sh\\n{body}\\n' > /workspace/calc.sh && chmod +x /workspace/calc.sh",
                    note=f"apply {desc}",
                )
                t_test = time.perf_counter()
                r_test = sb.exec("/workspace/test.sh", note=f"test {branch}")
                test_ms = (time.perf_counter() - t_test) * 1000.0
                status = "PASS" if r_test.exit_code == 0 else "FAIL"
                print(
                    f"[{branch}] fork={fork_ms:.2f} ms, test={status} "
                    f"(exit={r_test.exit_code}, {test_ms:.1f} ms): {r_test.stdout.strip()}"
                )
                if r_test.exit_code == 0 and winner is None:
                    winner = branch

            assert winner == "hypothesis-b"

            # 3. Merge winning branch back into `main` and inspect final diff offline (< 1 ms).
            sb.checkout("main")
            merge_res = sb.merge(winner, note=f"accept winning fix from {winner}")
            diff_items = sb.diff("main", winner)
            fixed_code = sb.read_file("/workspace/calc.sh", ref="main")
            total_ms = (time.perf_counter() - t_total) * 1000.0

            print(
                f"[merge] merged {winner} -> main ({merge_res['short_id']}, "
                f"remaining diff={len(diff_items)}, total={total_ms:.0f} ms)"
            )
            print("[fixed /workspace/calc.sh]")
            print(fixed_code.strip())


if __name__ == "__main__":
    main()
