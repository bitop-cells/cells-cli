# cells-cli

The Rust client for Bitop Cells. Check out [cells-core](https://github.com/bitop-cells/cells-core)
and [cells-controller](https://github.com/bitop-cells/cells-controller) beside
this repository. Both are local Cargo dependencies. No daemon or credentials
are needed.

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

## Try the lifecycle locally

The simulator uses SQLite and synthetic hosts. No real VM is created. This
example uses jq to extract the ID from a fresh allocation (generation 1).

```sh
cargo build --locked
db="$(mktemp -d)/fleet.sqlite"
cells() { ./target/debug/cells sim "$db" "$@"; }
cells init ../cells-core/examples/fleet.json
cells capacity
id=$(cells create run-1 ../cells-core/examples/cell.json | jq -r .cell.id)
cells stop "$id" 1       # compute returned; disks remain
cells start "$id" 1      # now generation 2, same deadline
cells offline coder-02
cells delete "$id" 2     # deleting, host cannot verify teardown yet
cells online coder-02
cells get "$id"          # deleted, reservation is zero
cells capacity           # original capacity restored
```

A successful delete request can return `deleting`. Check `cell.state` for
`deleted` before reporting reclamation. Expiration follows the same path on
the next simulator command, even for stopped Cells. Use a new create key to
request another Cell; replaying an old key does not resurrect a deleted one.
