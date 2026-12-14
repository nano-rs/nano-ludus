#!/usr/bin/env bash
# Offline test of nano_stack's storage-engine guard: an existing install keeps
# its engine, and a missing or half-written install is left alone. A stub
# `docker` on PATH stands in for the SIEM's volume list.
#
#   bash tests/engine_guard/run.sh
set -euo pipefail
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
TMP=$(mktemp -d "${TMPDIR:-/tmp}/nano-ludus-engine.XXXXXX")
trap 'rm -rf "$TMP"' EXIT
export ANSIBLE_NOCOLOR=1 ANSIBLE_DEPRECATION_WARNINGS=0 ANSIBLE_LOCALHOST_WARNING=0 ANSIBLE_INVENTORY_UNPARSED_WARNING=0

mkdir -p "$TMP/bin"
cat > "$TMP/bin/docker" <<'STUB'
#!/usr/bin/env bash
[[ "$1 $2" == "volume ls" ]] && [[ -f "$VOLUMES" ]] && cat "$VOLUMES"
exit 0
STUB
chmod +x "$TMP/bin/docker"
export PATH="$TMP/bin:$PATH"

fails=0
# check <case> <requested engine> <expect: ok|fail> <.env contents or "-" for none> [volumes]
check() {
    local name=$1 engine=$2 expect=$3 env=$4 volumes=${5:-}
    local dir="$TMP/$name" log="$TMP/$name.log" rc=0
    mkdir -p "$dir"
    [[ "$env" == "-" ]] || printf '%b' "$env" > "$dir/.env"
    printf '%b' "$volumes" > "$TMP/$name.volumes"
    VOLUMES="$TMP/$name.volumes" ansible-playbook -i "$HERE/../inventory.ini" "$HERE/guard.yml" \
        -e "nanosiem_install_dir=$dir" -e "nanosiem_storage_engine=$engine" > "$log" 2>&1 < /dev/null || rc=$?
    local passed=0
    if [[ "$expect" == ok ]]; then
        [[ $rc -eq 0 ]] && passed=1
    elif [[ $rc -ne 0 ]] && grep -q 'The role never switches engines' "$log"; then
        passed=1
    fi
    if [[ $passed -eq 1 ]]; then
        echo "ok   $name"
    else
        echo "FAIL $name (expected $expect, rc $rc)"; sed -n '1,40p' "$log"; fails=$((fails + 1))
    fi
    if grep -q 'test-secret' "$log"; then
        echo "FAIL $name: .env contents reached the log"; fails=$((fails + 1))
    fi
}

check fresh                 spool      ok   -
check spool-rerun           spool      ok   'NANO_INGEST_TOKEN=test-secret\nNANO_STORAGE_ENGINE=nanostore\n'
check spool-alias           nanostore  ok   'NANO_STORAGE_ENGINE="spool"\r\n'
check clickhouse-pinned     clickhouse ok   'NANO_STORAGE_ENGINE=clickhouse\n'
check pre26-pinned          clickhouse ok   'NANO_ADMIN_PASSWORD=test-secret\n' 'nano_nano-clickhouse-data\nnano_nano-postgres-data\n'
check half-written          spool      ok   'NANO_ADMIN_PASSWORD=test-secret\n' 'nano_nano-postgres-data\n'
check pre26-to-spool        spool      fail 'NANO_ADMIN_PASSWORD=test-secret\n' 'nano_nano-clickhouse-data\nnano_nano-postgres-data\n'
check clickhouse-to-spool   spool      fail 'NANO_STORAGE_ENGINE=clickhouse\n'
check spool-to-clickhouse   clickhouse fail 'NANO_STORAGE_ENGINE=nanostore\n'
check last-line-wins        spool      fail 'NANO_STORAGE_ENGINE=nanostore\nNANO_STORAGE_ENGINE=clickhouse\n'

if [[ $fails -ne 0 ]]; then
    echo "engine guard: $fails failure(s)"
    exit 1
fi
echo "engine guard: all passed"
