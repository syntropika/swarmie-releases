# Encrypted artifact transport

The manual **Encrypted artifact smoke test** workflow creates a synthetic fixture
on Windows x64. It receives a request ID, a source commit SHA and a public age
recipient. It does not accept commands, source archives or repository credentials.

Set the repository variable `ENCRYPTED_SMOKE_ACTORS` to a nonempty JSON list of
authorized GitHub identities. Include the identity that the private coordinator
uses to dispatch the workflow. Both the dispatch actor and the rerun actor must
be in this list. Dispatch the workflow from `main` only.

The job uses the root Bun pin and age 1.4.0. It checks a fixed SHA256 digest before
it extracts the age archive. The encrypted manifest binds the fixture to the
request, source revision, workflow revision, run ID and attempt. The only public
artifact file is `payload.age`. It expires after one day. The job removes its
temporary files after the upload. It does not save build or dependency caches.

The private coordinator generates the age identity and sends only its public
recipient. This repository receives no private decryption key or repository secret.
Workflow inputs, status and logs are public. Encryption protects file contents;
it does not authenticate the claims of an untrusted workflow author. Review and
pin the public workflow revision in the private coordinator.

## Local checks

Install the root-pinned Bun version. Install the locked development dependencies:

```sh
bun install --frozen-lockfile
bun run typecheck
```

Install age into a new task-owned directory outside the source checkout:

```sh
bun scripts/transport.ts install --directory "$SMOKE_TEST_AGE_TOOLS"
```

Set `SMOKE_TEST_AGE_TOOLS` to that directory. Run `bun test scripts`. The tests use
real age encryption. They check round trips, request and source mismatches, wrong
keys and modified ciphertext. Test files and keys are removed after each test.

This test does not qualify an application build, signing or release publication.
The first hosted run is required to qualify the Windows workflow.


## Build alpha clients

The private coordinator dispatches `alpha-build.yml` with the request ID, the
exact current `develop` commit, the alpha version and the public age recipient.
The same actor allowlist authorizes the alpha job.

Restrict the `alpha-build-source` GitHub environment to the `main` branch.
Set `SWARMIE_SOURCE_APP_CLIENT_ID` as an environment variable and
`SWARMIE_SOURCE_APP_PRIVATE_KEY` as an environment secret. Install this GitHub
App on the private `syntropika/swarmie` repository with Contents read
permission. The workflow requests an installation token for that repository and
revokes it after checkout.

The matrix runs the CLI library and executable tests on Linux, Windows and
macOS for x64 and arm64. Linux x64, Windows x64, macOS x64 and macOS arm64
also run the Desktop runtime library tests. The jobs run these targeted tests
in the release profile before building the CLI and Desktop release outputs.
The private coordinator runs the shared test suite.

Each job uploads its encrypted manifest, CLI binary and build log. Desktop jobs
also upload the encrypted archive used for private packaging. A failed test or
build uploads its encrypted diagnostic log and request manifest separately.
The ciphertext expires after one day.
