# Experimental MVP Integration

This package is an experimental, non-production deployment guide for
agent-enforcer-rs. It assumes a dedicated Linux user for the daemon and a
separate untrusted agent user.

Modes:
- OBSERVE: evaluate/authorize/audit only; no enforcement claim.
- ENFORCE_EXPERIMENTAL: enforce supported operations (FsWrite/FsDelete) only.

See setup.sh, start.sh, stop.sh, smoke-test.sh.
