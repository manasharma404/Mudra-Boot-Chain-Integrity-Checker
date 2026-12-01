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

@test "every command is built: none says it is not built yet" {
  for c in check capture analyse preflight report history predict fleet; do
    run "$BCIC" "$c" --help
    [ "$status" -eq 0 ]
    [[ "$output" != *"not built yet"* ]]
  done
}

@test "fleet without reports is a usage error" {
  run "$BCIC" fleet
  [ "$status" -eq 64 ]
}

@test "analyse on a path that does not exist exits 3 and still prints a verdict" {
  run "$BCIC" analyse "$BATS_TEST_TMPDIR/no-such-bundle"
  [ "$status" -eq 3 ]
  [[ "$output" == *"Could not check this computer"* ]]
}

@test "analyse without a bundle is a usage error" {
  run "$BCIC" analyse
  [ "$status" -eq 64 ]
}

@test "works when called through a symlink" {
  ln -s "$BCIC" "$BATS_TEST_TMPDIR/bcic"
  run "$BATS_TEST_TMPDIR/bcic" --help
  [ "$status" -eq 0 ]
}
