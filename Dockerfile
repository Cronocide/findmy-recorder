# findmy-recorder — see docs/IMPLEMENTATION_PLAN.md §7.
#
# build.sh runs a plain `docker build .` from the repo root with --platform and labels:
# no build args, no custom context. Everything here must be self-contained.
#
# The `test` stage is wired into the runtime stage's dependency graph on purpose. A stage
# nothing depends on is pruned by BuildKit, and a silently skipped test stage is worse
# than no test stage — so the runtime wheel is copied *from* `test`, which means the
# build fails if the tests fail.

# --------------------------------------------------------------------- builder
FROM python:3.14-slim AS builder
WORKDIR /build

COPY pyproject.toml README.md LICENSE NOTICE ./
COPY src/ ./src/

RUN pip install --no-cache-dir build \
 && python -m build --wheel

# ------------------------------------------------------------------------ test
# Offline tests only. Anything needing a real Apple account is marked
# @pytest.mark.live and deselected by pyproject.toml's addopts.
FROM builder AS test
COPY tests/ ./tests/

RUN pip install --no-cache-dir dist/*.whl pytest pytest-asyncio \
 && pytest -q tests/

# --------------------------------------------------------------------- runtime
FROM python:3.14-slim AS runtime

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    FINDMY_STATE_DIR=/data \
    FINDMY_2FA_FILE=/config/2fa_code \
    FINDMY_JSONL_PATH=/data/positions.jsonl

# From `test`, not `builder`: this is what makes the test stage load-bearing.
COPY --from=test /build/dist/*.whl /tmp/

RUN pip install --no-cache-dir /tmp/*.whl \
 && rm -f /tmp/*.whl \
 && useradd -r -u 1000 -m -d /home/findmy findmy \
 && mkdir -p /data /config \
 && chown findmy:findmy /data /config

USER findmy

# The only writable paths. /config is where the user drops the 2FA code;
# /data holds the persisted identity, keys, and the downloaded NAC binary.
VOLUME ["/data", "/config"]

# The start period is generous: a first run downloads IMDAppleServices, provisions
# anisette, and may sit waiting for a 2FA code.
HEALTHCHECK --interval=60s --timeout=10s --start-period=180s \
    CMD ["findmy-recorder", "healthcheck"]

ENTRYPOINT ["findmy-recorder"]
CMD ["run"]
