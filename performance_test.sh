#!/usr/bin/env bash

# Runs the k6 load test (docker-compose-performance.yml) against the API. The exit code of the
# `k6-perf-test` service is the exit code of this script: a crossed threshold fails CI.
#
# The API under test is the image named by IMAGE_REF. CI sets it to the published
# ghcr.io/mairie360/compliance-api:dev-<sha> image (the one promoted to staging and prod); when it is
# empty (local usage) the image is built from development.Dockerfile as compliance-api:local.

COMPOSE_FILE="docker-compose-performance.yml"
SERVICE_NAME="k6-perf-test"

if [ -z "${IMAGE_REF:-}" ]; then
    echo "==> [0/4] IMAGE_REF is empty: building compliance-api:local from development.Dockerfile..."
    IMAGE_REF="compliance-api:local"
    docker build -f development.Dockerfile -t "$IMAGE_REF" . || exit 1
fi
export IMAGE_REF
echo "==> API image under test: $IMAGE_REF"

# Fresh secrets for this run (test_secrets.sh): COMPLIANCE_API_TOKEN, the service secret the
# runner sends in X-Internal-Token (only services call this API, no JWT is accepted), and the
# Ed25519 public key the lib still requires at startup. Nothing is committed.
# shellcheck source=test_secrets.sh
source "$(dirname "$0")/test_secrets.sh" || exit 1

# Shared CI test files (OpenAPI coverage gate, MAIR-194: ZAP hook and k6 coverage module). CI
# checks mairie360/CICD out as cicd-repo/; locally it is cloned once at the cicd_version pinned in
# .github/workflows/cicd.yml (override with CICD_VERSION, e.g. a branch not released yet).
CICD_DIR="cicd-repo"
if [ ! -f "$CICD_DIR/tests/k6/coverage.js" ]; then
    CICD_VERSION="${CICD_VERSION:-$(sed -n 's/^[[:space:]]*cicd_version:[[:space:]]*\([^[:space:]#]*\).*/\1/p' .github/workflows/cicd.yml | head -n 1)}"
    echo "==> Fetching mairie360/CICD $CICD_VERSION into $CICD_DIR/..."
    rm -rf "$CICD_DIR"
    git clone --quiet --depth 1 --branch "$CICD_VERSION" https://github.com/mairie360/CICD "$CICD_DIR" || exit 1
fi

echo "==> [1/4] Starting the stack and the k6 load test..."
# Its own compose project: `down -v` then only drops this stack's volumes, never the dev stack's
# database (both files declare `postgres-data` and sit in the same folder).
export COMPOSE_PROJECT_NAME="compliance-api-performance-test"
docker compose -f "$COMPOSE_FILE" up -d

echo "==> [2/4] Waiting for the k6 load test to finish..."
docker compose -f "$COMPOSE_FILE" wait "$SERVICE_NAME"
EXIT_CODE=$?

echo "==> [3/4] Report (logs)..."
docker compose -f "$COMPOSE_FILE" logs "$SERVICE_NAME"

echo "==> [4/4] Cleaning up the containers..."
docker compose -f "$COMPOSE_FILE" down -v --remove-orphans

echo "----------------------------------------"
echo "Final exit code: $EXIT_CODE"
echo "----------------------------------------"

exit $EXIT_CODE
