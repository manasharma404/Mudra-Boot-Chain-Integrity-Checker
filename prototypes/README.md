# Prototypes from the labs

Scripts from the explainer's labs, kept exactly as written and tested there. They are references to port into `lib/bcic/`, and outputs to compare against; bcic never calls them.

| Script | What it does | Run on a fixture |
| --- | --- | --- |
| `readiness.sh` | Which of Microsoft's seven certificates are in KEK and db (uses `mokutil`, live machine only) | needs a real Secure Boot machine |
| `walk-esl.sh` | Walks the signature lists in an efivarfs file with `od` and arithmetic | `bash prototypes/walk-esl.sh fixtures/esl/mixed.bin` |
| `who-approved.sh` | Names the certificate in each PCR 7 authority event | `tpm2_eventlog fixtures/eventlog/event-moklisttrusted.bin > /tmp/m.yaml; bash prototypes/who-approved.sh < /tmp/m.yaml` |
| `policy_digests.py` | Recomputes each PCR 7 policy event's digest from its contents | `python3 prototypes/policy_digests.py /tmp/m.yaml` (every line should say MATCH) |

The two event-log scripts expect variable data as hex, which is how `tpm2_eventlog` 5.6 prints it. The golden files in `fixtures/eventlog/golden/` come from a newer version that decodes variable data into structures, so feed these scripts a fresh decode from your installed `tpm2_eventlog`, as above. Checked on 30 Nov 2026 with tpm2-tools 5.6: on `event-moklisttrusted.bin` the approver is Microsoft Corporation UEFI CA 2011 and all five policy digests match; that log's db is 3,143 bytes, the 2011-only size.
