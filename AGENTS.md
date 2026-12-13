# Command line

Start at `src/main.rs` for routing. Keep offline commands usable without configuration and preserve JSON stdout, exit codes and explicit controller failures.

Keep `cells-core`, `cells-controller`, `cells-runtime` beside this checkout. Use `./check fast` while iterating and `./check` before handoff.

The Python smoke scripts can create or delete real Cells. Use the Rust integration fixtures for local work.
