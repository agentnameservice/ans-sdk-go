#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Validates and computes SemVer alpha prerelease tags (`vX.Y.Z-alpha.N`) for
# agentnameservice/ans-sdk-go without interfering with stable release-please tags.

set -euo pipefail

ALPHA_TAG_RE='^v([0-9]+)\.([0-9]+)\.([0-9]+)-alpha\.([1-9][0-9]*)$'
SEMVER_BASE_RE='^([0-9]+)\.([0-9]+)\.([0-9]+)$'

usage() {
  cat >&2 << 'EOF'
Usage:
  scripts/alpha-version.sh validate <tag>
  scripts/alpha-version.sh next [--manifest <file>] [--base-version <X.Y.Z>] [--tags-file <file>]
EOF
  exit 2
}

cmd_validate() {
  local tag="${1:-}"
  if [[ ! "${tag}" =~ ${ALPHA_TAG_RE} ]]; then
    echo "invalid alpha tag '${tag}': expected vX.Y.Z-alpha.N (N >= 1, e.g. v0.3.0-alpha.1)" >&2
    return 1
  fi
  printf '%s\n' "${tag}"
}

compute_default_base_version() {
  local manifest="$1"
  if [[ ! -f "${manifest}" ]]; then
    echo "manifest file not found: ${manifest}" >&2
    return 1
  fi
  local current
  current="$(sed -n 's/.*"\."[[:space:]]*:[[:space:]]*"\([0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*\)".*/\1/p' "${manifest}" | head -n 1)"
  if [[ ! "${current}" =~ ${SEMVER_BASE_RE} ]]; then
    echo "unable to parse version from ${manifest}" >&2
    return 1
  fi
  local major="${BASH_REMATCH[1]}"
  local minor="${BASH_REMATCH[2]}"
  printf '%s.%s.0' "${major}" "$((minor + 1))"
}

cmd_next() {
  local manifest=".release-please-manifest.json"
  local base_version=""
  local tags_file=""

  while [[ $# -gt 0 ]]; do
    case "$1" in
      --manifest)
        manifest="${2:-}"
        shift 2
        ;;
      --base-version)
        base_version="${2:-}"
        shift 2
        ;;
      --tags-file)
        tags_file="${2:-}"
        shift 2
        ;;
      *)
        usage
        ;;
    esac
  done

  if [[ -z "${base_version}" ]]; then
    base_version="$(compute_default_base_version "${manifest}")"
  else
    base_version="${base_version#v}"
    if [[ ! "${base_version}" =~ ${SEMVER_BASE_RE} ]]; then
      echo "invalid base version '${base_version}': expected X.Y.Z" >&2
      return 1
    fi
  fi

  local tags_list=""
  if [[ -n "${tags_file}" ]]; then
    [[ -f "${tags_file}" ]] && tags_list="$(cat "${tags_file}")"
  else
    tags_list="$(git tag -l "v${base_version}-alpha.*" 2>/dev/null || true)"
  fi

  local max_n=0
  local prefix="v${base_version}-alpha."
  while IFS= read -r tag; do
    [[ -z "${tag}" ]] && continue
    if [[ "${tag}" == "${prefix}"* ]]; then
      local num="${tag#${prefix}}"
      if [[ "${num}" =~ ^[1-9][0-9]*$ ]] && (( num > max_n )); then
        max_n="${num}"
      fi
    fi
  done <<< "${tags_list}"

  printf 'v%s-alpha.%d\n' "${base_version}" "$((max_n + 1))"
}

main() {
  local sub="${1:-}"
  shift || true
  case "${sub}" in
    validate)
      [[ $# -eq 1 ]] || usage
      cmd_validate "$1"
      ;;
    next)
      cmd_next "$@"
      ;;
    *)
      usage
      ;;
  esac
}

main "$@"
