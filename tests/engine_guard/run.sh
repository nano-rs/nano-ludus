#!/usr/bin/env bash
# Offline test of nano_stack's storage-engine guard: an existing install keeps
# its engine, and a missing or half-written install is left alone. A stub
# `docker` on PATH stands in for the SIEM's volumes and their Compose labels.
#
#   bash tests/engine_guard/run.sh
set -euo pipefail
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
TMP=$(mktemp -d "${TMPDIR:-/tmp}/nano-ludus-engine.XXXXXX")
trap 'rm -rf "$TMP"' EXIT
export ANSIBLE_NOCOLOR=1 ANSIBLE_DEPRECATION_WARNINGS=0 ANSIBLE_LOCALHOST_WARNING=0 ANSIBLE_INVENTORY_UNPARSED_WARNING=0

# The stub prints the volumes in $VOLUMES ("<project> <volume>" per line) that
# match the label filters, or exits $DOCKER_RC to fake a daemon error.
mkdir -p "$TMP/docker-bin"
cat > "$TMP/docker-bin/docker" <<'STUB'
#!/usr/bin/env bash
[[ -n "${DOCKER_RC:-}" ]] && { echo "Cannot connect to the Docker daemon" >&2; exit "$DOCKER_RC"; }
[[ "$1 $2" == "volume ls" ]] || exit 0
project="" volume=""
while [[ $# -gt 0 ]]; do
    case "${2:-}" in
        label=com.docker.compose.project=*) project=${2#label=com.docker.compose.project=} ;;
        label=com.docker.compose.volume=*) volume=${2#label=com.docker.compose.volume=} ;;
    esac
    shift
done
while read -r p v; do
    [[ -n "$p" && "$p" == "$project" && "$v" == "$volume" ]] && echo "${p}_${v}"
done < "$VOLUMES"
exit 0
STUB
chmod +x "$TMP/docker-bin/docker"
# For the no-docker cases: the system bin dirs and ansible-playbook, linked
# one by one so a docker in /usr/bin (as on Linux) stays out.
mkdir -p "$TMP/nodocker-bin"
for dir in /usr/sbin /sbin /usr/bin /bin; do
    for tool in "$dir"/*; do
        [[ "$(basename "$tool")" == docker ]] || ln -sf "$tool" "$TMP/nodocker-bin/"
    done
done
ln -sf "$(command -v ansible-playbook)" "$TMP/nodocker-bin/ansible-playbook"

# Base64 of the secret lines below: slurp output is base64, so a dropped
# no_log would show these rather than the plain text.
SECRET_B64=(TkFOT19JTkdFU1RfVE9LRU49dGVzdC1zZWNyZXQ TkFOT19BRE1JTl9QQVNTV09SRD10ZXN0LXNlY3JldA)

fails=0
# check <case> <requested engine> <expect> <.env or "-" for none> [volumes] [options]
# expect: ok, fail (an engine-switch refusal) or fail:<text in the message>.
# options: nodocker (no docker on PATH), dockerfail, checkmode, slash (trailing
# slash on the install dir), dir=<install dir name>.
check() {
    local name=$1 engine=$2 expect=$3 env=$4 volumes=${5:-} opts=${6:-}
    local dirname=nano path="$TMP/docker-bin:$PATH" docker_rc="" rc=0 passed=0
    local want="The role never switches engines"
    local -a mode=()
    if [[ "$opts" == *nodocker* ]]; then path="$TMP/nodocker-bin"; fi
    if [[ "$opts" == *dockerfail* ]]; then docker_rc=1; fi
    if [[ "$opts" == *checkmode* ]]; then mode=(--check); fi
    if [[ "$opts" =~ dir=([a-z]+) ]]; then dirname=${BASH_REMATCH[1]}; fi
    if [[ "$expect" == fail:* ]]; then want=${expect#fail:}; expect=fail; fi
    local dir="$TMP/$name/$dirname" log="$TMP/$name.log" dir_arg
    dir_arg=$dir
    if [[ "$opts" == *slash* ]]; then dir_arg="$dir/"; fi
    mkdir -p "$dir"
    [[ "$env" == "-" ]] || printf '%b' "$env" > "$dir/.env"
    printf '%b' "$volumes" > "$TMP/$name.volumes"
    if PATH=$path command -v docker >/dev/null; then
        [[ "$opts" == *nodocker* ]] && { echo "FAIL $name: docker is still on PATH"; fails=$((fails + 1)); return; }
    fi
    PATH=$path DOCKER_RC=$docker_rc VOLUMES="$TMP/$name.volumes" \
        ansible-playbook -vvv "${mode[@]}" -i "$HERE/../inventory.ini" "$HERE/guard.yml" \
        -e "nanosiem_install_dir=$dir_arg" -e "nanosiem_storage_engine=$engine" > "$log" 2>&1 < /dev/null || rc=$?
    if [[ "$expect" == ok ]]; then
        [[ $rc -eq 0 ]] && passed=1
    elif [[ $rc -ne 0 ]] && grep -qF "$want" "$log"; then
        passed=1
    fi
    if [[ $passed -eq 1 ]]; then
        echo "ok   $name"
    else
        echo "FAIL $name (expected $expect, rc $rc)"; grep -E 'fatal|FAILED|"msg"' "$log" | head -5; fails=$((fails + 1))
    fi
    if grep -qE "test-secret|${SECRET_B64[0]}|${SECRET_B64[1]}" "$log"; then
        echo "FAIL $name: .env contents reached the log"; fails=$((fails + 1))
    fi
}

CH='nano nano-clickhouse-data\nnano nano-postgres-data\n'
PW='NANO_ADMIN_PASSWORD=test-secret\n'
check fresh                 spool      ok   -
check fresh-no-docker       spool      ok   -   ''   nodocker
check spool-rerun           spool      ok   'NANO_INGEST_TOKEN=test-secret\nNANO_STORAGE_ENGINE=nanostore\n'
check spool-alias           nanostore  ok   'NANO_STORAGE_ENGINE="Spool"\r\n'
check clickhouse-pinned     clickhouse ok   'NANO_STORAGE_ENGINE=clickhouse\n'
check unrecorded-pinned     clickhouse ok   "$PW" "$CH"
check half-written          spool      ok   "$PW" 'nano nano-postgres-data\n'
check env-no-docker         spool      ok   "$PW" ''   nodocker
check retired-v1-volumes    spool      ok   "$PW" 'nanosiem nano-clickhouse-data\n'
check custom-project        spool      ok   "${PW}COMPOSE_PROJECT_NAME=lab\n" "$CH"
check unrecorded-to-spool   spool      fail "$PW" "$CH"
check custom-dir-to-spool   spool      fail "$PW" 'siem nano-clickhouse-data\n' dir=siem
check project-to-spool      spool      fail "${PW}COMPOSE_PROJECT_NAME='Lab'\n" 'lab nano-clickhouse-data\n'
check checkmode-to-spool    spool      fail "$PW" "$CH" checkmode
check docker-error          spool      'fail:Cannot connect to the Docker daemon' "$PW" "$CH" dockerfail
check clickhouse-to-spool   spool      fail 'NANO_STORAGE_ENGINE=clickhouse\n'
check spool-to-clickhouse   clickhouse fail 'NANO_STORAGE_ENGINE=nanostore\n'
check last-line-wins        spool      fail 'NANO_STORAGE_ENGINE=nanostore\nNANO_STORAGE_ENGINE=clickhouse\n'
check unknown-engine        clickhouse 'fail:which is not spool, nanostore or clickhouse' 'NANO_STORAGE_ENGINE=clickhouse2\n'
check inplace-spool         spool      'fail:NANO_STORAGE_INPLACE=1' 'NANO_STORAGE_ENGINE=nanostore\nNANO_STORAGE_INPLACE=1\n'
check trailing-slash        spool      fail "$PW" "$CH" slash
check inplace-unrecorded    clickhouse 'fail:NANO_STORAGE_INPLACE=1' "${PW}NANO_STORAGE_INPLACE=1\n" "$CH"
check inplace-clickhouse    clickhouse 'fail:NANO_STORAGE_INPLACE=1' 'NANO_STORAGE_ENGINE=nanostore\nNANO_STORAGE_INPLACE="1"\n'

if [[ $fails -ne 0 ]]; then
    echo "engine guard: $fails failure(s)"
    exit 1
fi
echo "engine guard: all passed"
