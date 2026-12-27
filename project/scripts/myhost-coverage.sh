#!/usr/bin/env bash
set -euo pipefail

# 1. Das Compose-Projekt relativ zum Skript finden, damit es aus jedem
#    Arbeitsverzeichnis aufgerufen werden kann.
project_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
repo_dir="${project_dir%/*}"
application_dir="$project_dir/application"
compose_project="${COMPOSE_PROJECT_NAME:-django-neustart}"
compose=(docker compose --project-name "$compose_project" --file "$project_dir/docker-compose.dev.yml")
service="dev-web"
coverage_version="7.17.0"
report_root="${MYHOST_COVERAGE_DIR:-$repo_dir/coverage-reports}"

# 2. Jede Testdatei vor dem Containerstart suchen und ihren Pfad in einen
#    Django-Testnamen umwandeln. Ohne Argument MyHost testen.
if (( $# == 0 )); then
    set -- test_MyHost.py
fi

test_labels=()
declare -A selected_labels=()
for test_selection in "$@"; do
    test_selection="${test_selection#./}"
    test_selection="${test_selection#project/application/}"
    if [[ ! "$test_selection" =~ ^([[:alnum:]_]+/)*[[:alnum:]_]+\.[pP][yY]$ ]]; then
        printf 'Aufruf: %s [Testdatei.py oder relativer Pfad] ...\n' "${0##*/}" >&2
        exit 2
    fi

    mapfile -d '' -t test_files < <(
        find "$application_dir" -type f -iname 'test*.py' -ipath "*/$test_selection" -print0
    )
    if (( ${#test_files[@]} == 0 )); then
        printf 'Keine Testdatei für %s unter project/application gefunden.\n' "$test_selection" >&2
        exit 2
    fi
    if (( ${#test_files[@]} > 1 )); then
        printf 'Mehrere Dateien passen zu %s. Gib einen der folgenden Pfade an.\n' "$test_selection" >&2
        printf '  %s\n' "${test_files[@]#"$repo_dir/"}" >&2
        exit 2
    fi

    test_file="${test_files[0]#"$application_dir/"}"
    test_module="${test_file%.py}"
    test_label="${test_module//\//.}"
    if [[ ! ${selected_labels[$test_label]+selected} ]]; then
        selected_labels[$test_label]=1
        test_labels+=("$test_label")
        printf 'Ausgewählte Testdatei: %s\n' "$test_file"
    fi
done

report_group=multiple-tests
if (( ${#test_labels[@]} == 1 )); then
    report_group="${test_labels[0]##*.}"
fi
printf -v report_title '%s, ' "${test_labels[@]}"
report_title="Coverage – ${report_title%, }"

# 3. Für MyHost allein den bisherigen Bericht zu host.py beibehalten. Bei
#    anderen Auswahlen den Produktivcode der Django-Apps erfassen.
coverage_scope=(--source=main,user,vulnerability_mgmt '--omit=*/tests/*,*/tests.py,*/test_*.py,*/migrations/*')
if (( ${#test_labels[@]} == 1 )) && [[ "${test_labels[0]}" == main.tests.test_core.test_MyHost ]]; then
    coverage_scope=('--include=*/main/core/host.py')
fi

# 4. Den Dev-Webcontainer prüfen. Bei Bedarf den Dienst mit seinen
#    Abhängigkeiten starten und auf deren Bereitschaft warten.
running_container="$("${compose[@]}" ps --status running --quiet "$service")"
if [[ -n "$running_container" ]]; then
    mounted_project="$(docker inspect --format '{{range .Mounts}}{{if eq .Destination "/microservice"}}{{.Source}}{{end}}{{end}}' "$running_container")"
    if [[ "$mounted_project" != "$project_dir" ]]; then
        printf 'Der Compose-Dienst %s verwendet einen anderen Checkout: %s\n' "$service" "$mounted_project" >&2
        printf 'Wähle für diesen Checkout einen eigenen COMPOSE_PROJECT_NAME.\n' >&2
        exit 1
    fi
    printf 'Der Entwicklungscontainer %s läuft bereits.\n' "$service"
else
    printf 'Starte den Entwicklungscontainer %s.\n' "$service"
    "${compose[@]}" up --detach --no-recreate --wait --wait-timeout 90 "$service"
fi

# 5. Im Container ein eigenes temporäres Verzeichnis für diesen Lauf
#    anlegen und es beim Beenden des Skripts aufräumen.
container_dir="$("${compose[@]}" exec -T "$service" mktemp -d /tmp/myhost-coverage.XXXXXXXX)"
trap '"${compose[@]}" exec -T "$service" rm -rf -- "$container_dir" >/dev/null 2>&1 || true' EXIT

"${compose[@]}" exec -T --workdir /microservice/application "$service" \
    sh -eu -s -- "$container_dir" "$coverage_version" "$report_title" \
    "${coverage_scope[@]}" manage.py test "${test_labels[@]}" --parallel=1 <<'CONTAINER_SCRIPT'
    run_dir="$1"
    coverage_version="$2"
    report_title="$3"
    shift 3

    # 6. Coverage.py in eine temporäre Python-Umgebung installieren,
    #    die das vorhandene Django und seine Abhängigkeiten mitbenutzt.
    printf 'Bereite Coverage.py %s vor.\n' "$coverage_version"
    python -m venv --system-site-packages "$run_dir/venv"
    coverage_python="$run_dir/venv/bin/python"
    "$coverage_python" -m pip --disable-pip-version-check install --quiet "coverage==$coverage_version"

    # 7. Die Dev-Ersatzdienste für diesen Testprozess aktivieren und
    #    Logs und Coverage-Daten im temporären Verzeichnis speichern.
    mkdir -p "$run_dir/logs"
    export MICRO_SERVICE="$run_dir" COVERAGE_FILE="$run_dir/.coverage"
    export DEV_MODE=True USE_LDAP=False IPAM_TYPE=DUMMY FIREWALL_TYPE=DUMMY
    export SCANNER_DUMMY=True SMTP_DUMMY=True PYTHONDONTWRITEBYTECODE=1

    # 8. Alle ausgewählten Testdateien in einem Django-Testlauf ausführen
    #    und dabei Anweisungen sowie Verzweigungen gemeinsam messen.
    "$coverage_python" -m coverage run --branch "$@"

    # 9. Aus denselben Messdaten die Terminalübersicht und den
    #    vollständigen HTML-Bericht erstellen.
    "$coverage_python" -m coverage report --skip-empty -m
    "$coverage_python" -m coverage html --skip-empty --title "$report_title" -d "$run_dir/html"
CONTAINER_SCRIPT

# 10. Den Bericht unter dem Testnamen oder unter multiple-tests ablegen.
#     Jeder Lauf erhält einen eigenen Ordner für seine Ergebnisse.
test_report_root="$report_root/$report_group"
mkdir -p -- "$test_report_root"
test_report_root="$(cd -- "$test_report_root" && pwd)"
report_dir="$(mktemp -d "$test_report_root/run-XXXXXXXX")"
"${compose[@]}" cp "${service}:${container_dir}/html/." "$report_dir/"

printf '\nHTML-Bericht im Browser öffnen\n%s/index.html\n' "$report_dir"
