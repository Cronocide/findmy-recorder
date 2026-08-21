# findmy-recorder

# This project is non-functional. Do Not Use It.

Record Find My People positions from your Apple account, on Linux, without a Mac.

[![Build Status](https://jenkins.cronocide.net/buildStatus/icon?job=git.cronocide.net%2Ffindmy-recorder%2Fmaster&subject=Jenkins%20Build)](https://jenkins.cronocide.net/job/git.cronocide.net/job/findmy-recorder/job/master/)

A headless container that logs in to your Apple Account, registers itself as a Find My
messaging identity, and polls the location shares **that people have already accepted with
you** — decrypting each report locally and handing it to a pluggable exporter. Ships with
a JSON-lines exporter and a [Dawarich](https://dawarich.app/) exporter.

_Written by Claude._

---

## What it can and cannot do

These are properties of Apple's protocol, not choices this project made, and the code is
built so they cannot be violated:

- **Read-only, on shares that already exist.** There is no code path that sends an
  invitation, creates or edits a share, changes family membership, or acts on a device
  (no play-sound, no lost mode). Do not file a feature request for one.
- **Consent is enforced by Apple.** You cannot see someone's location unless their account
  is actively sharing it with the account you sign in as. Nothing here changes that.
- **The sharing device must be online once.** Apple delivers the per-share key from a
  device that currently holds it. Until such a device answers, you will see
  `WAITING FOR KEY DELIVERY` and no positions. That is normal, it is not an error, and
  nobody needs to re-share anything. Once the key is cached locally, polling needs no
  further round trip.

This is private-API use against your own account for your own consented shares. The tool
treats rate limiting and login frugality as correctness requirements — see
[Why it never exits on an auth failure](#why-it-never-exits-on-an-auth-failure).

---

## Quickstart

```bash
mkdir -p ./data ./config

docker run -d --name findmy-recorder \
  -v "$PWD/data:/data" \
  -v "$PWD/config:/config" \
  -e FINDMY_APPLE_ID=you@example.com \
  -e FINDMY_APPLE_PASSWORD='your-password' \
  git.cronocide.net/cronocide/findmy-recorder:latest
```

Then watch the log. On the first run it will ask for a two-factor code:

```
======================================
  TWO-FACTOR CODE NEEDED
======================================
  Apple has sent a code via trusted-device.
  Write the six digits to the mapped file:

      echo 123456 > /config/2fa_code
```

So, from the host:

```bash
echo 123456 > ./config/2fa_code
```

The file is read, submitted, and **shredded** immediately. The session is persisted to
`/data`, so a restart never asks again — and `FINDMY_APPLE_PASSWORD` is only needed for
that first run. You can drop it from the environment afterwards.

Positions start appearing in `./data/positions.jsonl`.

### The two volumes must be writable by uid 1000

The image runs as a non-root user, uid 1000. A bind-mounted host directory keeps the
host's ownership, so if `./data` or `./config` belongs to someone else, nothing inside
the container can write to them.

The daemon checks both directories at startup — before it contacts Apple at all — and
exits with the exact command to fix it rather than failing later, halfway through a
login. If you hit it:

```bash
chown -R 1000:1000 ./data ./config
```

or run the container as yourself with `--user "$(id -u):$(id -g)"`, in which case the
directories should be owned by you.

### Doing the login separately

`findmy-recorder login` runs authentication and registration, persists everything, and
exits. Useful for getting 2FA out of the way before starting the long-running service:

```bash
docker run --rm -it \
  -v "$PWD/data:/data" -v "$PWD/config:/config" \
  -e FINDMY_APPLE_ID=you@example.com \
  -e FINDMY_APPLE_PASSWORD='your-password' \
  git.cronocide.net/cronocide/findmy-recorder:latest login
```

### First run needs egress to GitHub

Generating Apple's NAC validation data requires emulating `IMDAppleServices`, a
proprietary Apple binary. **It is deliberately not in this repository or in any published
image** — shipping it would redistribute Apple's code. Instead the container downloads it
on first run into `/data/nac/`, verifies it against a pinned SHA-1, and caches it there. A
digest mismatch is fatal; it will never fall back to an unverified binary.

So the container needs outbound HTTPS to `github.com` the first time it starts. After
that, the state volume has it. If the upstream URL ever disappears, host the file yourself
and point `FINDMY_NAC_BINARY_URL` at it.

---

## docker-compose

```yaml
services:
  findmy-recorder:
    image: git.cronocide.net/cronocide/findmy-recorder:latest
    restart: unless-stopped
    volumes:
      - ./data:/data
      - ./config:/config
    environment:
      FINDMY_APPLE_ID: you@example.com
      # Only needed on the very first run; remove it once ./data has a session.
      FINDMY_APPLE_PASSWORD_FILE: /run/secrets/apple_password

      # Record everyone who shares with you, with friendly names.
      FINDMY_LABELS: "alice@example.com=Alice,bob@example.com=Bob"
      FINDMY_POLL_INTERVAL: "300"

      # Both exporters, called in this order.
      FINDMY_EXPORTERS: "jsonl,dawarich"
      FINDMY_JSONL_PATH: /data/positions.jsonl
      FINDMY_JSONL_MAX_BYTES: "52428800"
      FINDMY_DAWARICH_URL: https://dawarich.example.com
      FINDMY_DAWARICH_API_KEY_FILE: /run/secrets/dawarich_key
    secrets:
      - apple_password
      - dawarich_key

secrets:
  apple_password:
    file: ./secrets/apple_password
  dawarich_key:
    file: ./secrets/dawarich_key
```

Every secret accepts a `_FILE` variant naming a path to read it from. The `_FILE` form
wins if both are set.

---

## Commands

| Command | What it does |
|---|---|
| `run` | The continuous loop. The container default. |
| `login` | Authenticate and register, persist state, exit. |
| `status` | Print persisted state: handles, shares, cached keys, last report. **No network.** |
| `probe` | One fetch cycle printed to stdout. Exports nothing. |
| `healthcheck` | Exit 0 if the last successful fetch is within `2 × poll interval`. |
| `config` | Print the resolved configuration with secrets redacted. |

`--dump-raw <dir>` makes `probe` and `run` write decrypted plaintexts to disk. Useful for
debugging the payload mapper — but the dumps contain location data and key material, so
delete them when you are done.

---

## Configuration

Every setting has a CLI flag **and** an environment variable. Precedence is
**CLI > ENV > default**.

### Core

| Environment | CLI | Default | Notes |
|---|---|---|---|
| `FINDMY_APPLE_ID` | `--apple-id` | — | Required. |
| `FINDMY_APPLE_PASSWORD` / `_FILE` | `--apple-password` | — | First run only. |
| `FINDMY_STATE_DIR` | `--state-dir` | `/data` | Persisted identity and keys. Must be a volume. |
| `FINDMY_2FA_FILE` | `--2fa-file` | `/config/2fa_code` | Where you write the code. |
| `FINDMY_2FA_METHOD` | `--2fa-method` | `trusted-device` | `trusted-device` \| `sms` |
| `FINDMY_2FA_PHONE_ID` | `--2fa-phone-id` | — | Required for `sms`. |
| `FINDMY_2FA_TIMEOUT` | `--2fa-timeout` | `0` | Seconds. `0` waits forever — see below. |
| `FINDMY_ANISETTE_MODE` | `--anisette-mode` | `local` | `local` \| `remote` |
| `FINDMY_ANISETTE_URL` | `--anisette-url` | — | Required for `remote`. |
| `FINDMY_NAC_MODE` | `--nac-mode` | `local` | `local` \| `remote` |
| `FINDMY_NAC_URL` | `--nac-url` | — | Required for `remote`. |
| `FINDMY_NAC_BINARY_URL` | `--nac-binary-url` | *(nacserver)* | Where `IMDAppleServices` comes from. |
| `FINDMY_NAC_BINARY_SHA1` | `--nac-binary-sha1` | `e1181cca…59bd13` | Mismatch is fatal. |
| `FINDMY_TARGETS` | `--target` | *(all)* | fmId or handle, repeatable. Empty records everyone. |
| `FINDMY_LABELS` | `--label` | — | `handle=Name` or `fmId=Name`, repeatable. |
| `FINDMY_POLL_INTERVAL` | `--poll-interval` | `300` | Seconds. Minimum 30. |
| `FINDMY_MAX_REPORT_AGE` | `--max-report-age` | `86400` | Cold-start flood guard, in seconds. |
| `FINDMY_EXPORTERS` | `--exporter` | `jsonl` | Comma list; order is call order. |
| `FINDMY_EXPORT_FAIL_MODE` | `--export-fail-mode` | `warn` | `warn` \| `fatal` |
| `FINDMY_LOG_LEVEL` | `--log-level` | `INFO` | |
| `FINDMY_LOG_FORMAT` | `--log-format` | `text` | `text` \| `json` |
| `FINDMY_DUMP_RAW` | `--dump-raw` | — | Writes decrypted plaintexts. Sensitive. |

### jsonl exporter

| Environment | Default | Notes |
|---|---|---|
| `FINDMY_JSONL_PATH` | `/data/positions.jsonl` | `-` writes to stdout. |
| `FINDMY_JSONL_INCLUDE_RAW` | `false` | Include the decrypted payload verbatim. |
| `FINDMY_JSONL_MAX_BYTES` | `0` | `0` disables rotation. |
| `FINDMY_JSONL_ROTATE_KEEP` | `5` | |

Appends one compact JSON object per line, flushing and `fsync`-ing after every batch, so a
killed container loses nothing. The file is never rewritten.

### dawarich exporter

| Environment | Default | Notes |
|---|---|---|
| `FINDMY_DAWARICH_URL` | — | Base URL, e.g. `https://dawarich.example.com`. |
| `FINDMY_DAWARICH_API_KEY` / `_FILE` | — | Required. |
| `FINDMY_DAWARICH_AUTH` | `bearer` | `bearer` \| `query` |
| `FINDMY_DAWARICH_BATCH_SIZE` | `50` | Clamped to 1–500. |
| `FINDMY_DAWARICH_TIMEOUT` | `30` | Seconds. |
| `FINDMY_DAWARICH_VERIFY_TLS` | `true` | |

Posts to `/api/v1/overland/batches`. `bearer` is the default because `query` puts your API
key in the URL, where reverse proxies log it.

---

## Writing your own exporter

Exporters are discovered through the `findmy_recorder.exporters` entry-point group, and
third-party ones go through exactly the same registry as the built-ins.

```python
# myexporter/__init__.py
from collections.abc import Sequence
from findmy_recorder.exporters import Exporter
from findmy_recorder.model import Position


class MyExporter(Exporter):
    name = "mine"

    @classmethod
    def from_config(cls, cfg):
        # Raise ConfigError here for anything checkable without I/O.
        return cls()

    async def startup(self) -> None:
        """Validate paths and credentials. Runs before any Apple traffic."""

    async def export(self, positions: Sequence[Position]) -> None:
        for position in positions:
            print(position.display_name, position.latitude, position.longitude)

    async def close(self) -> None:
        """Flush and release."""
```

```toml
# pyproject.toml
[project.entry-points."findmy_recorder.exporters"]
mine = "myexporter:MyExporter"
```

Then `FINDMY_EXPORTERS=jsonl,mine`.

Three things worth knowing:

- You receive **batches**, so a batching backend does not have to re-batch.
- Your failures are isolated. Raising will not stop fetching or block another exporter;
  the call is retried a few times and then dropped with a log line (or, with
  `FINDMY_EXPORT_FAIL_MODE=fatal`, brings the process down).
- Optional `Position` fields are `None` when Apple did not send them. **Do not treat
  `None` accuracy as `0`** — that claims a perfect fix.

---

## How it works

```
GrandSlam auth ─▶ IDS delegate ─▶ authenticateDS ─▶ id-register
       │                                               │
       ▼                                               ▼
  Friends initClient (find fmId)          APNs connect + topic subscribe
       │                                               │
       ▼                                               ▼
  SubscribeAndFetch(distributeKeys) ──▶ IDS push arrives (pair-ec/NGM)
                                                       │
                                                       ▼
                                    decrypt NGM envelope ─▶ P-224 share key
                                                       │
                                                       ▼
                        SearchParty fetch ─▶ decrypt report ─▶ coordinate
```

Two independent encryption layers are involved and the code keeps them strictly apart:
**NGM** (P-256, AES-CTR) protects the key handoff between devices, and **SearchParty**
(P-224, AES-GCM) encrypts the location reports themselves.

The full protocol write-up is in
[`docs/fetching_findmy_positions.md`](docs/fetching_findmy_positions.md).

### Why it never exits on an auth failure

If the process exited when Apple rejected something, Docker would restart it, and it would
authenticate again — repeatedly, forever. Repeated logins risk an Apple account lock. So
authentication failures back off *in process*, capped at an hour, and the container stays
up. The same reasoning is why `FINDMY_2FA_TIMEOUT` defaults to waiting indefinitely rather
than giving up.

Every credential the tool obtains is persisted to `/data`, and a restart with usable state
makes **zero** Apple authentication calls.

A **rejected password** is the one exception to the retry rule, and it is treated as its
own case: retrying it would never succeed, and every attempt is another failed login
against the account. So `run` neither retries nor exits. It prints what to fix and parks —
no further Apple traffic, container still up, healthcheck reporting unhealthy — until you
correct the password and restart it. `login` and `probe`, being one-shot commands, print
the same explanation and exit `2`.

### One deliberate TLS concession

The APNs courier connection is client-certificate TLS, and the certificate is the one
Apple's Albert activation service issues for the state volume — signed with **SHA-1**.
OpenSSL 3 will not load a SHA-1-signed certificate into a TLS context at its default
security level, so that one context runs at `SECLEVEL=0`. Nothing else in the tool does.

The certificate cannot be re-signed and the courier will not accept a client without it,
so this is not avoidable. What the lower level would otherwise have relaxed is restored
by hand: TLS 1.2 remains the floor, the known-weak cipher suites are excluded by name,
and the server's chain is still verified against the pinned Apple roots. See
`_allow_apples_sha1_device_cert` in `src/findmy_recorder/apns/connection.py`.

---

## Troubleshooting

| What you see | What it means |
|---|---|
| `cannot write to /config …` | The volume's ownership. This is checked at startup, before any Apple call, and the message names the uid/gid involved and the `chown` that fixes it. |
| `APPLE REJECTED THE PASSWORD` | Exactly that. Use the Apple Account password, not an app-specific one, and check that `$`, `!`, or quotes survived your compose file. Not retried, on purpose — fix it and restart. |
| A 2FA code that seems to do nothing | Check the file's permissions, not just the directory's: a code file created as root inside a writable directory is logged as unreadable, once, at `ERROR`. `chmod a+r` it, or delete it and write it again as uid 1000. |
| SIGINT/Ctrl-C during a 2FA wait | Stops it. A second signal exits immediately, without waiting for the clean shutdown. |
| `ca md too weak` | An older build. Apple's push certificate is SHA-1 and OpenSSL refuses it at the default security level; see [One deliberate TLS concession](#one-deliberate-tls-concession). |
| `KEY DELIVERY WAS NEVER REQUESTED` | The key-distribution call failed, so Apple was never asked to have the sharing device send its key. Waiting will not help — the banner names the underlying error. Distinct from `WAITING FOR KEY DELIVERY`, which means the request *did* land and the sharing device simply has to come online once. |
| `WAITING FOR KEY DELIVERY` | Normal. A device belonging to the person sharing with you has to be online once. It retries every poll, forever. |
| `handles[i].status = 5051` | Ignorable, and already ignored, as long as the outer status is `0` and handles came back. |
| `status 6001` | Generic reject from `authenticateDS` or `id-register`. Wrong CSR parameters, wrong encoding, or a wrong service layout. Also reported when Contact Key Verification or Advanced Data Protection is enabled on the account. |
| `status 6004` | Validation data expired. Retried automatically. |
| Empty HTTP `200` from `SubscribeAndFetch` | The `fetch` field was sent as an object instead of an array, or a topic-derived APNs token was used instead of the base courier token. |
| HTTP `400` from the Friends API | Integer enum values were sent where Apple expects `Codable` strings. |
| HTTP `401` | A wrong-scope MobileMe token. These are service-scoped: `mmeFMFAppToken` for Friends, `searchPartyToken` for SearchParty. |
| `no recognisable coordinate` | The decrypted payload used field names the mapper does not know. Run `probe --dump-raw`, look at the plaintext, and add the names to `src/findmy_recorder/searchparty/mapper.py`. |
| NAC digest mismatch | Refused on purpose. Do not work around it — that binary gets emulated. |
| Positions never appear, no errors | Check that `com.apple.private.ids` is in the subscribed topics. It is the courier gate, and without it Find My packets never arrive, silently. |

`findmy-recorder status` prints what state actually exists, without touching the network.
It is the first thing to run when something is confusing.

### A note on the location payload schema

The decrypted SearchParty payload's field names are not documented anywhere, and were not
observable while this was written. The mapper therefore accepts several plausible
spellings for each field and leaves anything it cannot find as `None`. Latitude, longitude
and the timestamp are solid; the optional fields (accuracy, altitude, speed, battery) may
need a one-line addition once you have seen a real payload. `probe --dump-raw` exists for
exactly this, and unmapped keys are logged at `DEBUG`.

---

## Development

```bash
python -m venv .venv && .venv/bin/pip install -e '.[dev]'
.venv/bin/pytest          # offline; anything needing a real account is marked `live`
.venv/bin/ruff check .
```

The container build runs the offline test suite as a build stage, and the runtime image is
built from that stage's output — so a failing test fails `docker build`.

Vendored upstream source lives under `src/findmy_recorder/_vendor/`, and
[`_vendor/MANIFEST.toml`](src/findmy_recorder/_vendor/MANIFEST.toml) records every file's
origin, its upstream SHA-256, and every local modification. Nothing outside `_vendor/`
imports upstream internals directly.

`build.sh` and `Jenkinsfile` are shared CI boilerplate — leave them alone.

---

## Credits

Thank you [@zerotistic](https://github.com/zerotistic) for the
[write-up](https://zerotistic.blog/posts/find-my-people-linux/) on fetching Find My
locations, which is the basis for the entire protocol implementation here.

This project is substantially built on two others:

- **[pypush](https://github.com/JJTech0130/pypush)** by JJTech0130 — the APNs binary
  protocol, IDS request signing, Albert activation, and the Unicorn-based NAC emulation
  are vendored from it.
- **[rustpush](https://github.com/stek29/rustpush)** by stek29 — the clearest available
  reference for Find My service registration, the NGM key derivation, and the curve
  choices. Ported, not copied.

Also **[FindMy.py](https://github.com/malmeloo/FindMy.py)** by malmeloo (MIT), used as an
installed dependency for GrandSlam login and anisette.

See [NOTICE](./NOTICE) for full attribution.

## License

Licensed under the [Server Side Public License, Version 1](./LICENSE).

Note **SSPL §13**: if you offer the functionality of this program to third parties *as a
service*, you must publish the complete Service Source Code under the same license. For a
self-hosted container recording your own family's locations this is a non-event. Keep it
in mind before adding any hosted or multi-tenant mode.
