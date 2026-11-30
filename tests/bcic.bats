#!/usr/bin/env bats
# Command-line smoke tests for bin/bcic.

setup() {
  BCIC="$BATS_TEST_DIRNAME/../bin/bcic"
}

@test "--help lists every command from docs/SPEC.md" {
  run "$BCIC" --help
  [ "$status" -eq 0 ]
  for c in check capture analyse report app notify history predict fleet; do
    [[ "$output" == *"  $c "* ]]
  done
}

@test "unknown command exits 64" {
  run "$BCIC" frobnicate
  [ "$status" -eq 64 ]
}

@test "a command not built yet exits 69 and names its block" {
  run "$BCIC" fleet
  [ "$status" -eq 69 ]
  [[ "$output" == *"block B7"* ]]
}

@test "works when called through a symlink" {
  ln -s "$BCIC" "$BATS_TEST_TMPDIR/bcic"
  run "$BATS_TEST_TMPDIR/bcic" --help
  [ "$status" -eq 0 ]
}
