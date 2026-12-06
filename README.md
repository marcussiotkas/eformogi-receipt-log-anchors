# Anchors for the Eformogi receipt log

This repository holds the signed tree heads (`sth/`), the leaves they cover (`leaves/`), the public key (`keys/`), the offline verifier (`verifier/`) and the specification the heads follow (`spec/`). A daily job writes it.

The schedule: a head is signed at 04:30 UTC on a day the log grew and stamped with OpenTimestamps in the same run; a second daily job at 05:10 UTC completes the stamp with its Bitcoin attestation and writes it beside its head as `sth/<size>.ots`. An outsider who sees a day with no new head while receipts newer than the last head exist should treat the log as paused from that day. The same facts are at https://eformogi.com/.well-known/anchor-schedule.json.

The latest head is also published as a checkpoint in the C2SP format, in `checkpoint` and `checkpoints/<size>`, under the origin `eformogi.com/log/v1`. No witness cosigns it yet, and the list of witnesses will appear here when one does.
