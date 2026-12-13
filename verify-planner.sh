#!/bin/sh
# The trusted packager installs the planner-only executable as ./app.
set -eu
test ! -e ../plan.json
mkdir results
fixtures=tests/planner
./app plan "$fixtures/cell.json" "$fixtures/fleet.json" > results/plan
cmp "$fixtures/expected.json" results/plan
echo "Selected coder-02 with the expected placement reasons"
./app --json plan - "$fixtures/fleet.json" < "$fixtures/oversize.json" > results/blocked
cmp "$fixtures/blocked.json" results/blocked
echo "Oversized request correctly returned unschedulable"
rc=0
printf '%s\n' '{"unexpected_field":"never-echo"}' |
    ./app plan - "$fixtures/fleet.json" > results/out 2> results/error || rc=$?
test "$rc" -eq 2
test ! -s results/out
printf '%s\n' '{"column":19,"error":"invalid_cell_json","line":1}' > results/expected-error
cmp results/expected-error results/error
echo "Invalid request rejected without echoing its contents"
cp results/plan ../plan.json
