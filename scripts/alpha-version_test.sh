#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Regression tests for the alpha prerelease channel:
#   - SemVer alpha tag validation
#   - Deterministic sequential next-tag calculation (numeric sorting)
#   - GoReleaser prerelease isolation (Homebrew/Scoop skip_upload: auto, prerelease: auto)
#   - Alpha release workflow safety invariants (no tap PAT, --prerelease --latest=false, dry_run default)

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/ans-alpha-test-XXXXXX")"
trap 'rm -rf "${TMP_DIR}"' EXIT

assert_eq() {
  local got="$1" want="$2" label="$3"
  if [[ "${got}" != "${want}" ]]; then
    echo "FAIL [${label}]: got '${got}', want '${want}'" >&2
    exit 1
  fi
}

# 1. Tag validation accepts valid alpha tags
for ok_tag in "v0.3.0-alpha.1" "v0.3.0-alpha.12" "v1.0.0-alpha.1" "v2.4.5-alpha.99"; do
  got="$(bash "${ROOT_DIR}/scripts/alpha-version.sh" validate "${ok_tag}")"
  assert_eq "${got}" "${ok_tag}" "valid tag ${ok_tag}"
done

# 2. Tag validation rejects stable, malformed, zero-indexed, or floating inputs
for bad_tag in "" "latest" "main" "v0.3.0" "0.3.0-alpha.1" "v0.3.0-alpha.0" "v0.3.0-beta.1" "v0.3.0-alpha.1.2" "v0.3.0-alpha.1;id"; do
  if bash "${ROOT_DIR}/scripts/alpha-version.sh" validate "${bad_tag}" >/dev/null 2>&1; then
    echo "FAIL [reject tag]: expected '${bad_tag}' to be rejected" >&2
    exit 1
  fi
done
echo "PASS: alpha tag validation"

# 3. Deterministic next-tag computation
MANIFEST="${TMP_DIR}/manifest.json"
printf '{ ".": "0.2.0" }\n' > "${MANIFEST}"
EMPTY_TAGS="${TMP_DIR}/empty.tags"
: > "${EMPTY_TAGS}"

assert_eq \
  "$(bash "${ROOT_DIR}/scripts/alpha-version.sh" next --manifest "${MANIFEST}" --tags-file "${EMPTY_TAGS}")" \
  "v0.3.0-alpha.1" \
  "first alpha from 0.2.0"

SEQ_TAGS="${TMP_DIR}/seq.tags"
cat > "${SEQ_TAGS}" << 'EOF'
v0.2.0
v0.3.0-alpha.1
v0.3.0-alpha.2
v0.3.0-alpha.9
v0.3.0-alpha.10
v0.4.0-alpha.1
EOF

assert_eq \
  "$(bash "${ROOT_DIR}/scripts/alpha-version.sh" next --manifest "${MANIFEST}" --tags-file "${SEQ_TAGS}")" \
  "v0.3.0-alpha.11" \
  "numeric increment past alpha.10"

assert_eq \
  "$(bash "${ROOT_DIR}/scripts/alpha-version.sh" next --base-version 0.4.0 --tags-file "${SEQ_TAGS}")" \
  "v0.4.0-alpha.2" \
  "explicit base version increment"
echo "PASS: deterministic next-tag calculation"

# 4. GoReleaser prerelease isolation invariants
GORELEASER="${ROOT_DIR}/.goreleaser.yaml"
SKIP_COUNT="$(grep -c '^[[:space:]]*skip_upload:[[:space:]]*auto$' "${GORELEASER}")"
assert_eq "${SKIP_COUNT}" "2" "both brews and scoops must set skip_upload: auto"
grep -q '^[[:space:]]*prerelease:[[:space:]]*auto$' "${GORELEASER}" || {
  echo "FAIL: .goreleaser.yaml must set release.prerelease: auto" >&2
  exit 1
}
grep -q 'name_template: "ans-cli_{{ .Version }}_{{ .Os }}_{{ .Arch }}"' "${GORELEASER}" || {
  echo "FAIL: .goreleaser.yaml archive name_template drifted" >&2
  exit 1
}
grep -q 'name_template: checksums.txt' "${GORELEASER}" || {
  echo "FAIL: .goreleaser.yaml checksums.txt template missing" >&2
  exit 1
}
echo "PASS: GoReleaser prerelease isolation invariants"

# 5. Alpha workflow safety invariants
WF="${ROOT_DIR}/.github/workflows/release-alpha.yml"
if grep -q 'HOMEBREW_SCOOP_TAP_ANS_PAT' "${WF}"; then
  echo "FAIL: release-alpha.yml must never pass HOMEBREW_SCOOP_TAP_ANS_PAT" >&2
  exit 1
fi
grep -q '"v\*\.\*\.\*-alpha\.\*"' "${WF}" || { echo "FAIL: release-alpha.yml push.tags must use valid GitHub Actions glob v*.*.*-alpha.*" >&2; exit 1; }
grep -q -- '--prerelease' "${WF}" || { echo "FAIL: release-alpha.yml must pass --prerelease" >&2; exit 1; }
grep -q -- '--latest=false' "${WF}" || { echo "FAIL: release-alpha.yml must pass --latest=false" >&2; exit 1; }
grep -q -- '--verify-tag' "${WF}" || { echo "FAIL: release-alpha.yml must pass --verify-tag" >&2; exit 1; }
grep -q -- '--skip=homebrew,scoop' "${WF}" || { echo "FAIL: release-alpha.yml must skip homebrew and scoop pipes" >&2; exit 1; }
grep -q 'go test -race' "${WF}" || { echo "FAIL: release-alpha.yml must run go test -race gate" >&2; exit 1; }
echo "PASS: release-alpha.yml safety invariants"
