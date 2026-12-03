# Swarmie releases

This repository runs two workflows for the private Swarmie repository.
**Build alpha clients** checks out the selected Swarmie revision, builds the
CLI and Desktop clients, and uploads encrypted outputs. Signing and release
publication run in the private repository.

**Encrypted artifact smoke test** exercises the transport with a synthetic
Windows file.

See [encrypted artifact transport](docs/encrypted-artifacts.md).
