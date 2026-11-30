# Fixtures

- `eventlog/*.bin`: real TPM event logs from the tpm2-tools test suite (`test/integration/fixtures/`), BSD 3-clause, licence in `eventlog/LICENSE-tpm2-tools`.
- `eventlog/golden/*.yaml`: the same logs decoded by `tpm2_eventlog` (tpm2-tools' `event-pretty` fixtures), each ending with a `pcrs:` replay table.
- `esl/`: signature lists built in the labs from Microsoft's published certificates (`knowledge/certs/`).

What each file exercises is in `docs/TESTING.md`. Never edit fixtures; add new ones instead.
