#!/usr/bin/env python3
"""AI Coding Agent Parallel Tree-Search Demo using ampul v2 Python SDK.

Demonstrates:
  1. Booting a warm MicroVM session (`~200 ms`), writing a buggy repo, and confirming failure (`~2 ms` exec).
  2. Saving 1 Live-RAM `.vzsave` + CoW ext4 snapshot.
  3. Forking 4 competing hypotheses in parallel (`ampul fanout`) across 4 isolated hardware MicroVMs.
  4. Promoting the winning branch & atomically applying the verified fix back to host!
"""

from __future__ import annotations

import os
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "sdks" / "python"))

from ampul import AmpulClient  # noqa: E402


def find_ampul_bin() -> str:
    if env_bin := os.environ.get("AMPUL_BIN"):
        return env_bin
    for rel in ("target/release/ampul", "target/debug/ampul"):
        cand = ROOT / rel
        if cand.is_file():
            return str(cand)
    return "ampul"


def main() -> None:
    ampul_bin = find_ampul_bin()
    with tempfile.TemporaryDirectory(prefix="ampul-v2-tree-search-") as td:
        tmp = Path(td)
        repo = tmp / "repo"
        repo.mkdir()
        (repo / "calc.py").write_text("def add(a, b):\n    return a - b\n")
        (repo / "test_calc.py").write_text(
            "import unittest\nfrom calc import add\n\n"
            "class T(unittest.TestCase):\n"
            "    def test_add(self):\n"
            "        self.assertEqual(add(2, 3), 5)\n"
        )
        (repo / ".env").write_text("SECRET_API_KEY=never-enters-vm\n")

        t0 = time.perf_counter()
        with AmpulClient(ampul_bin=ampul_bin, state_dir=tmp / "state") as client:
            # 1. Warm interactive session: verify bug fails in ~2 ms warm exec (and .env is absent!)
            with client.start_sandbox(
                image="python:3.12-alpine",
                vcpus=2,
                ram_mib=128,
                workdir="/work",
                mounts=[f"{repo}:/work"],
            ) as sb:
                r1 = sb.exec("test ! -e /work/.env && python3 -m unittest /work/test_calc.py")
                print(f"[warm] boot={sb.boot_ms}ms repro exit={r1.exit_code} ({r1.exec_ms}ms)")
                assert r1.exit_code != 0

            # 2. Save 1 Live-RAM snapshot of the pre-mounted workspace
            snap_dir = tmp / "snap"
            snap = client.snapshot(
                image="python:3.12-alpine",
                vcpus=2,
                ram_mib=128,
                workdir="/work",
                mounts=[f"{repo}:/work"],
                out_dir=snap_dir,
            )
            print(
                f"[snapshot] saved {snap['mem_bytes'] / 1048576:.2f} MiB RAM in {snap['save_ms']}ms"
            )

            # 3. Parallel Best-of-4 MicroVM fan-out from 1 Live-RAM snapshot!
            candidates = [
                ("try-mul", "printf 'def add(a, b):\\n    return a * b\\n' > /work/calc.py && python3 -m unittest /work/test_calc.py"),
                ("try-add", "printf 'def add(a, b):\\n    return a + b\\n' > /work/calc.py && python3 -m unittest /work/test_calc.py"),
                ("try-sub", "printf 'def add(a, b):\\n    return b - a\\n' > /work/calc.py && python3 -m unittest /work/test_calc.py"),
                ("try-div", "printf 'def add(a, b):\\n    return a // b\\n' > /work/calc.py && python3 -m unittest /work/test_calc.py"),
            ]
            fanout = client.fanout(
                from_snapshot=snap_dir,
                out_dir=tmp / "fanout",
                branches=len(candidates),
                branch_names=[name for name, _ in candidates],
                commands=[cmd for _, cmd in candidates],
            )
            print(
                f"[fanout] {fanout['branches_count']} parallel MicroVMs in {fanout['total_wall_ms']}ms wall clock"
            )
            winner = None
            for br in fanout["branches"]:
                status = "PASS" if br["exit_code"] == 0 else "FAIL"
                print(f"  {br['branch']:<10} {status} (r2e={br['restore_to_first_exec_ms']}ms)")
                if br["exit_code"] == 0 and winner is None:
                    winner = br["branch"]
            assert winner == "try-add"

            # 4. Promote winner (discarding 3 losers) and verify audit ledger
            prom = client.promote(winner, fanout_dir=fanout["out_dir"], target=tmp / "winner.ext4")
            print(
                f"[promote] winner={prom['branch']} discarded={prom['discarded_branches']} "
                f"total={(time.perf_counter() - t0) * 1000:.0f}ms"
            )


if __name__ == "__main__":
    main()
