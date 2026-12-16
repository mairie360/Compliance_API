#!/usr/bin/env bash

# Runs the Postman collection committed under tests/postman/ with newman
# (docker-compose-integration.yml). The exit code of the `newman` service is the exit code of
# this script, so CI fails on the first failing request (`--bail`). No Postman account or API
# key is needed.
#
# The API under test is the image named by IMAGE_REF. CI sets it to the published
# ghcr.io/mairie360/compliance-api:dev-<sha> image (the one promoted to staging and prod); when it is
# empty (local usage) the image is built from development.Dockerfile as compliance-api:local.

COMPOSE_FILE="docker-compose-integration.yml"
SERVICE_NAME="newman"

if [ -z "${IMAGE_REF:-}" ]; then
    echo "==> [0/4] IMAGE_REF is empty: building compliance-api:local from development.Dockerfile..."
    IMAGE_REF="compliance-api:local"
    docker build -f development.Dockerfile -t "$IMAGE_REF" . || exit 1
fi
export IMAGE_REF
echo "==> API image under test: $IMAGE_REF"

# Fresh secrets for this run (test_secrets.sh): COMPLIANCE_API_TOKEN, the service secret the
# collection sends in X-Internal-Token, and the Ed25519 key pair whose public key the lib still
# requires at startup.
# shellcheck source=test_secrets.sh
source "$(dirname "$0")/test_secrets.sh" || exit 1
# A valid session JWT whose role is `service`, signed with the run's key (the Postman sandbox cannot
# sign EdDSA): what an administrator gets by creating a role named `service`. It must be refused.
JWT_ROLE_SERVICE="$(sign_jwt 1 service 3600)" || exit 1
export JWT_ROLE_SERVICE

echo "==> [1/4] Starting the stack and the newman collection..."
# Its own compose project: `down -v` then only drops this stack's volumes, never the dev stack's
# database (both files declare `postgres-data` and sit in the same folder).
export COMPOSE_PROJECT_NAME="compliance-api-integration-test"
docker compose -f "$COMPOSE_FILE" up -d

echo "==> [2/4] Waiting for the newman collection to finish..."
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
