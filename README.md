# cells-cli

The Rust client for Bitop Cells. Check out [cells-core](https://github.com/bitop-cells/cells-core) beside this repository;
it is currently a local Cargo dependency. No daemon or credentials are needed.

```sh
cargo test --locked
cargo run --quiet --locked -- plan ../cells-core/examples/cell.json ../cells-core/examples/fleet.json
cargo run --quiet --locked -- plan - ../cells-core/examples/fleet.json < ../cells-core/examples/cell.json
```

`cells plan <cell.json|-> <fleet.json>` performs a local simulation only.
A valid request returns one JSON object on stdout and exits 0, including
when the status is `unschedulable`. Check `plan.proposed_host` and the per-host
`plan.evaluations` rather than parsing text. Bad input or usage returns a JSON
error on stderr and exits 2.
