# Security policy

pq-switch handles private keys, so we take reports seriously.

## Reporting a vulnerability

Email **prateekkokhshrestha@gmail.com** with "SECURITY" in the subject. Do not open a public GitHub issue. Include the version (`pqswitch check`), steps to reproduce, and the impact you expect. Never include real private keys.

We aim to acknowledge reports within 2 business days and to agree a fix and disclosure date with you. We credit reporters in the release notes unless you ask us not to.

## Supported versions

Only the latest release gets security fixes.

## Scope

pq-switch uses OpenSSL's implementations of ML-KEM, ML-DSA and SLH-DSA. Problems in those algorithms belong to the OpenSSL project (https://openssl-library.org/policies/general/security-policy/). Report to us anything about how pq-switch generates, stores or combines keys, file permissions, the seal/open format, or the `migrate`/`rollback` commands.
