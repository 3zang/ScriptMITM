#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_DIR}"

NETWORK_NAME="${MACVLAN_NETWORK:-lan}"
CONTAINER_IP="${CONTAINER_IP:-192.168.0.200}"

if ! command -v docker >/dev/null 2>&1; then
  echo "docker CLI not found." >&2
  exit 1
fi

if docker compose version >/dev/null 2>&1; then
  COMPOSE=(docker compose)
elif command -v docker-compose >/dev/null 2>&1; then
  COMPOSE=(docker-compose)
else
  echo "Docker Compose v2 (docker compose) or docker-compose is required." >&2
  exit 1
fi

if ! docker network inspect "${NETWORK_NAME}" >/dev/null 2>&1; then
  echo "Docker macvlan network '${NETWORK_NAME}' does not exist." >&2
  echo "Run first: sudo ./scripts/setup-macvlan.sh" >&2
  exit 1
fi

"${COMPOSE[@]}" up -d --build
"${COMPOSE[@]}" ps

echo "Web console: http://${CONTAINER_IP}:8080"
if [[ -z "${ADMIN_PASSWORD:-}" && -f data/admin-password ]]; then
  echo "Generated admin password file: ${REPO_DIR}/data/admin-password"
fi