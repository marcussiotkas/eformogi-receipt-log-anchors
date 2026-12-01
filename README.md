# Anchors for the Eformogi receipt log

This repository holds the signed tree heads (`sth/`), the leaves they cover (`leaves/`), the public key (`keys/`) and the offline verifier (`verifier/`). A daily job writes it.

The latest head is also published as a checkpoint in the C2SP format, in `checkpoint` and `checkpoints/<size>`, under the origin `eformogi.com/log/v1`. No witness cosigns it yet, and the list of witnesses will appear here when one does.
