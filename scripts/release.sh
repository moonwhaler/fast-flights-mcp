#!/usr/bin/env bash
# Build the amd64 image with podman and push it to GHCR.
#   scripts/release.sh            # test, build, push :<version> and :latest
#                                 # needs committed changes and an unpublished version
#   scripts/release.sh --no-push  # test and build only
set -euo pipefail
cd "$(dirname "$0")/.."

IMAGE="${IMAGE:-ghcr.io/moonwhaler/fast-flights-mcp}"
VERSION="$(sed -n 's/^version = "\(.*\)"/\1/p' pyproject.toml | head -n1)"
[[ -n "$VERSION" ]] || { echo "could not read version from pyproject.toml" >&2; exit 1; }

if [[ "${1:-}" != "--no-push" ]]; then
  [[ -z "$(git status --porcelain)" ]] || { echo "commit or stash the local changes first" >&2; exit 1; }
  published="$(podman search --list-tags --limit 1000 --format '{{.Tag}}' "$IMAGE")"
  if grep -qxF "$VERSION" <<<"$published"; then
    echo "$IMAGE:$VERSION is already published; bump the version in pyproject.toml" >&2
    exit 1
  fi
fi

uv run pytest -q

podman build \
  --format docker \
  --platform linux/amd64 \
  --pull=newer \
  -t "$IMAGE:$VERSION" \
  -t "$IMAGE:latest" \
  .

if [[ "${1:-}" == "--no-push" ]]; then
  echo "Built $IMAGE:$VERSION (not pushed)"
  exit 0
fi

podman push "$IMAGE:$VERSION"
podman push "$IMAGE:latest"
echo "Pushed $IMAGE:$VERSION and :latest"
