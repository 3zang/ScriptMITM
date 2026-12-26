#!/usr/bin/env bash
set -euo pipefail

IMAGE="${1:-${IMAGE:-scriptmitm:local}}"
PUSH="${PUSH:-0}"
if [[ "${2:-}" == "--push" ]]; then
  PUSH=1
fi
PLATFORM="${PLATFORM:-linux/amd64}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_DIR}"

if ! command -v docker >/dev/null 2>&1; then
  echo "docker CLI not found." >&2
  exit 1
fi
if ! docker info >/dev/null 2>&1; then
  echo "Docker daemon is not reachable. Start Docker first." >&2
  exit 1
fi

echo "Building ${IMAGE} for ${PLATFORM}..."
docker build --pull --platform "${PLATFORM}" --tag "${IMAGE}" .

if [[ "${PUSH}" == "1" ]]; then
  echo "Pushing ${IMAGE}..."
  docker push "${IMAGE}"
  echo "Pushed ${IMAGE}."
else
  echo "Built ${IMAGE} locally."
  echo "Push with: $0 ${IMAGE} --push"
fi