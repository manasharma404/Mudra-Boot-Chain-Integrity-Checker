#!/usr/bin/env bats
# Objective 1 in Bash: tools/bash-eventlog.sh must agree with bcic's Python parser on every fixture
# log, event by event (index, PCR, type, SHA-256 digest or SHA-1 for old logs).

setup() {
  ROOT="$BATS_TEST_DIRNAME/.."
}

python_list() {
  PYTHONPATH="$ROOT/lib" python3 - "$1" <<'PY'
import sys
from bcic.parsers.eventlog import parse
log = parse(open(sys.argv[1], "rb").read())
for e in log.events:
    if e.pcr <= 7:
        d = e.digests.get("sha256") or next(iter(e.digests.values()), b"")
        print(e.index, e.pcr, e.type_name, d.hex())
PY
}

@test "the Bash reader matches the Python parser on every fixture log" {
  for log in "$ROOT"/fixtures/eventlog/*.bin; do
    ours=$(bash "$ROOT/tools/bash-eventlog.sh" "$log")
    theirs=$(python_list "$log")
    [ -n "$ours" ]
    [ "$ours" = "$theirs" ] || { echo "differs on $log"; false; }
  done
}

@test "the Bash reader stops cleanly on a cut log" {
  log=$(ls "$ROOT"/fixtures/eventlog/*.bin | head -n 1)
  head -c 3000 "$log" > "$BATS_TEST_TMPDIR/cut.bin"
  run bash "$ROOT/tools/bash-eventlog.sh" "$BATS_TEST_TMPDIR/cut.bin"
  [ "$status" -eq 0 ]
}
