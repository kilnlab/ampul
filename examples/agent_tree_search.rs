use std::time::Instant;

use ampul::{Policy, RunOptions, Sandbox};

/// AI Coding Agent Tree-Search demo using embedded `ampul::Sandbox` + warm `SandboxSession`.
///
/// Run with: `cargo run --example agent_tree_search`
fn main() -> ampul::Result<()> {
    let dir = tempfile::tempdir()?;
    let amp_path = dir.path().join("agent_tree_search.amp");
    let started = Instant::now();

    let mut sb = Sandbox::create(&amp_path, "alpine:3.21", Policy::default())?;
    let mut sess = sb.session()?;
    println!("warm MicroVM booted in {} ms", sess.boot_ms());

    // 1. Seed a buggy script + test suite on `main`.
    sess.run([
        "sh",
        "-ec",
        r#"
mkdir -p /workspace
cat <<'EOF' > /workspace/calc.sh
#!/bin/sh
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
"#,
    ])?;

    let repro = sess.run(["/workspace/test.sh"])?;
    println!(
        "[main] repro exit={} ({} ms)",
        repro.exit_code, repro.duration_ms
    );

    // 2. Branch and test two competing fixes inside hardware-isolated MicroVMs.
    let hypotheses = [
        ("hypothesis-a", "echo $(( $1 * $2 ))"),
        ("hypothesis-b", "echo $(( $1 + $2 ))"),
    ];
    let mut winner: Option<&str> = None;

    for (branch, expr) in hypotheses {
        let t_fork = Instant::now();
        sess.fork(branch, Some("main"))?;
        sess.checkout(branch)?;
        let fork_ms = t_fork.elapsed().as_secs_f64() * 1000.0;

        sess.run_with(
            [
                "sh",
                "-ec",
                &format!("printf '#!/bin/sh\\n{expr}\\n' > /workspace/calc.sh && chmod +x /workspace/calc.sh"),
            ],
            &RunOptions {
                note: format!("apply {branch}"),
                ..RunOptions::default()
            },
        )?;
        let check = sess.run(["/workspace/test.sh"])?;
        println!(
            "[{branch}] fork={fork_ms:.2} ms, exit={}, step={} ms, out={}",
            check.exit_code,
            check.duration_ms,
            String::from_utf8_lossy(&check.stdout).trim()
        );
        if check.exit_code == 0 && winner.is_none() {
            winner = Some(branch);
        }
    }

    // 3. Merge winning fix back into `main` via 3-way LCA merge and clean up.
    let win = winner.expect("at least one hypothesis passes");
    sess.checkout("main")?;
    let merged = sess.merge(win, "accept winning fix")?;
    let fixed =
        String::from_utf8_lossy(&sess.read_file("main", "/workspace/calc.sh")?).into_owned();
    sess.close()?;

    println!(
        "[merge] merged '{win}' -> main ({}), total={:.0} ms",
        merged.snapshot.short_id(),
        started.elapsed().as_secs_f64() * 1000.0
    );
    println!("[fixed /workspace/calc.sh]\n{}", fixed.trim());
    Ok(())
}
