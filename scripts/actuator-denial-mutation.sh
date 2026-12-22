#!/usr/bin/env bash
# The mutation half of the actuator audit (#48): for every checked-out Spring service
# under ROOT, permit /actuator/** ahead of its role gate and check that the service's
# own actuator tests go red. A test that stays green under that mutation does not
# guard the gate, whatever it asserts.
#
# Per repo, on a scratch copy (the checkout itself is never touched):
#   1. baseline: run the test classes that mention /actuator (the same files
#      scripts/actuator-denial-inventory.sh finds); they must all pass, or the repo is
#      reported "baseline-red" and not judged; a class that is red on its own (for
#      example a full-boot test whose database is not running) is left out and named,
#      and the rest are judged;
#   2. mutation: insert  ex.pathMatchers("/actuator/**").permitAll();  before the first
#      line of the security config that gates /actuator/** (or the gateway's
#      INFRA_PATHS) on a role, and run the same classes again; at least one test
#      must fail.
# A build that cannot run at all (no test reports written, e.g. a dependency missing
# from an offline cache) is "no-build", never a pass. Its last Maven lines go to stderr.
#
# Usage: scripts/actuator-denial-mutation.sh [ROOT] [REPO...]
#   ROOT defaults to the parent of this repo; REPO names limit the run.
#   MVN (default "mvn -o -q") is the Maven command, e.g. MVN="./mvnw -q".
# Exit 0 when every judged repo went red under the mutation, 1 otherwise.
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=${1:-$(cd "$here/../.." && pwd)}
shift || true
only=" $* "
MVN=${MVN:-mvn -o -q}
EXEMPT="hugmesh-remote-fragment"
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT

# Prints "<failures+errors> <tests> <failing classes, comma-separated or ->" summed over
# the surefire reports in $1.
count() {
  python3 - "$1" <<'PY'
import glob, re, sys
f = t = 0
bad = []
for p in glob.glob(sys.argv[1] + "/target/surefire-reports/TEST-*.xml"):
    head = open(p, encoding="utf-8", errors="replace").read(4096)
    m = re.search(r'<testsuite\b[^>]*>', head)
    if not m:
        continue
    attrs = dict(re.findall(r'(\w+)="([^"]*)"', m.group(0)))
    t += int(attrs.get("tests", 0))
    n = int(attrs.get("failures", 0)) + int(attrs.get("errors", 0))
    f += n
    if n:
        bad.append(attrs.get("name", "?").rsplit(".", 1)[-1])
print(f, t, ",".join(sorted(bad)) or "-")
PY
}

run_tests() {  # dir classes -> "<failures> <tests> <failing classes>"
  rm -rf "$1/target/surefire-reports"
  (cd "$1" && $MVN -Dtest="$2" -Dsurefire.failIfNoSpecifiedTests=false test >"$1/.mutation-mvn.log" 2>&1)
  count "$1"
}

bad=0
printf '%-34s %-14s %-14s %s\n' REPO BASELINE MUTATED VERDICT
for pom in "$root"/hugmesh-*/pom.xml; do
  repo=$(dirname "$pom"); name=$(basename "$repo")
  [ "$only" = "  " ] || case "$only" in *" $name "*) ;; *) continue;; esac
  grep -q 'spring-boot' "$pom" || continue
  ls "$repo"/src/main/resources/application* >/dev/null 2>&1 || continue
  case " $EXEMPT " in *" $name "*) printf '%-34s %-14s %-14s %s\n' "$name" - - exempt; continue;; esac
  cfg=$(grep -rlE 'pathMatchers\((INFRA_PATHS|"/actuator/\*\*")\)\.has' "$repo/src/main/java" 2>/dev/null | head -1)
  if [ -z "$cfg" ]; then
    printf '%-34s %-14s %-14s %s\n' "$name" - - "no-gate-line (read its security config by hand)"; bad=$((bad+1)); continue
  fi
  classes=$(grep -rIl '/actuator' "$repo/src/test/java" 2>/dev/null | xargs -r -n1 basename | sed 's/\.java$//' | sort -u | paste -sd, -)
  if [ -z "$classes" ]; then
    printf '%-34s %-14s %-14s %s\n' "$name" - - "no-tests"; bad=$((bad+1)); continue
  fi
  copy="$scratch/$name"
  rm -rf "$copy"; mkdir -p "$copy"
  (cd "$repo" && tar --exclude=./target --exclude=./.git -cf - .) | (cd "$copy" && tar -xf -)
  read -r bf bt bcls < <(run_tests "$copy" "$classes")
  if [ "$bt" = 0 ]; then
    printf '%-34s %-14s %-14s %s\n' "$name" "no-build" - "no-build"; tail -5 "$copy/.mutation-mvn.log" >&2; bad=$((bad+1)); continue
  fi
  note=""
  if [ "$bf" != 0 ]; then
    # A class that is red before the mutation cannot show anything about it (for
    # example a full-boot test whose database is not running here). Judge the
    # classes that passed, and name the ones left out.
    keep=$(tr ',' '\n' <<<"$classes" | grep -vxF -f <(tr ',' '\n' <<<"$bcls") | paste -sd, -)
    if [ -z "$keep" ]; then
      printf '%-34s %-14s %-14s %s\n' "$name" "$bf/$bt fail" - "baseline-red ($bcls)"; bad=$((bad+1)); continue
    fi
    classes=$keep
    read -r bf bt _ < <(run_tests "$copy" "$classes")
    if [ "$bt" = 0 ] || [ "$bf" != 0 ]; then
      printf '%-34s %-14s %-14s %s\n' "$name" "$bf/$bt fail" - "baseline-red"; bad=$((bad+1)); continue
    fi
    note=" (left out, red before the mutation: $bcls)"
  fi
  rel=${cfg#"$repo"/}
  python3 - "$copy/$rel" <<'PY' || { printf '%-34s %-14s %-14s %s\n' "$name" "$bt pass" - "mutation-not-applied"; bad=$((bad+1)); continue; }
import re, sys
p = sys.argv[1]
src = open(p, encoding="utf-8").read()
m = re.search(r'^([ \t]*)(\w+)\.pathMatchers\((INFRA_PATHS|"/actuator/\*\*")\)\.has', src, re.M)
if not m:
    sys.exit(1)
line = f'{m.group(1)}{m.group(2)}.pathMatchers("/actuator/**").permitAll(); // MUTATION (#48)\n'
open(p, "w", encoding="utf-8").write(src[:m.start()] + line + src[m.start():])
PY
  read -r mf mt _ < <(run_tests "$copy" "$classes")
  if [ "$mt" = 0 ]; then
    verdict="no-build after mutation"; bad=$((bad+1))
  elif [ "$mf" = 0 ]; then
    verdict="SURVIVED: no test failed with /actuator/** permitted"; bad=$((bad+1))
  else
    verdict="red (killed)"
  fi
  printf '%-34s %-14s %-14s %s\n' "$name" "$bt pass" "$mf/$mt fail" "$verdict$note"
done
exit $(( bad > 0 ))
