#!/usr/bin/env bash
# Lists, for every checked-out Spring repo under ROOT, the test files that assert
# actuator denial, and prints the repos that lack either half of the contract:
#   * a signed-in ROLE_USER gets 403 on /actuator/*
#   * an anonymous caller gets 401 on /actuator/*
# Usage: scripts/actuator-denial-inventory.sh [ROOT]   (default: the parent of this repo)
# Exit 0 when every Spring service has both halves, 1 when any has a gap.
# A heuristic grep, not a proof: it finds the tests, a person still reads them.
set -uo pipefail
root=${1:-$(cd "$(dirname "$0")/../.." && pwd)}
gaps=0
# Repos that cannot carry the test, with the reason. remote-fragment is a pod-internal
# sync sidecar: no Spring Security on its classpath, no user principal, and only the
# actuator listens (port 8081, never routed by the gateway), so "ROLE_USER gets 403"
# has no meaning there. Its exposure is a network-policy question, not a test.
EXEMPT="hugmesh-remote-fragment"
printf '%-40s %-10s %-10s %s\n' REPO USER-403 ANON-401 TEST-FILES
for pom in "$root"/hugmesh-*/pom.xml; do
  [ -f "$pom" ] || continue
  repo=$(dirname "$pom")
  grep -q 'spring-boot' "$pom" || continue
  # only services: a library has no src/main/resources/application*.{yml,yaml,properties}
  ls "$repo"/src/main/resources/application* >/dev/null 2>&1 || continue
  case " $EXEMPT " in *" $(basename "$repo") "*) printf '%-40s %-10s %-10s %s\n' "$(basename "$repo")" exempt exempt "(no Spring Security; pod-internal sidecar)"; continue;; esac
  files=$(grep -rIl '/actuator' "$repo/src/test" 2>/dev/null || true)
  u=no; a=no
  if [ -n "$files" ]; then
    # shellcheck disable=SC2086
    if grep -IlE 'isForbidden|FORBIDDEN|\b403\b' $files 2>/dev/null | xargs -r grep -lE 'ROLE_USER|"USER"|roles *= *"USER"|withMockUser|\bUSER\b' >/dev/null 2>&1; then u=yes; fi
    # shellcheck disable=SC2086
    if grep -IlE 'isUnauthorized|UNAUTHORIZED|\b401\b' $files >/dev/null 2>&1; then a=yes; fi
  fi
  [ "$u" = yes ] && [ "$a" = yes ] || gaps=$((gaps+1))
  printf '%-40s %-10s %-10s %s\n' "$(basename "$repo")" "$u" "$a" "$(echo "$files" | sed "s|$repo/||" | tr '\n' ' ')"
done
[ "$gaps" = 0 ] || { echo "gaps: $gaps repo(s)" >&2; exit 1; }
