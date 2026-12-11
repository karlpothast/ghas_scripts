#!/bin/bash

set -euo pipefail

usage() {
    cat <<'EOF'
Usage: get_dependabot_rpt.sh [OWNER/REPO] [--state STATE] [--json]

Print a terminal grid: app, severity, package, version, fix version, cve-id.
Reports only high and critical severity alerts.
Defaults to open alerts, highest severity first.
App comes from apps/APP or packages/APP in the manifest path; root manifests
use "*". Version is the dependency requirement when available, otherwise
the advisory vulnerable range (the API does not provide installed versions).
Fix version is GitHub's first patched version for that alert, or "N/A" when
none is provided; it is not necessarily the latest release or a fix for all advisories.
Without OWNER/REPO, use the repository in the current directory via gh repo view.

Options:
  --state STATE  open (default), closed, fixed, dismissed, auto_dismissed, or all
  --json         Print the selected alerts as a JSON array instead of a report
  -h, --help     Show this help

Examples:
  get_dependabot_rpt.sh karlpothast/ghas-npm-lab
  get_dependabot_rpt.sh --state closed
  get_dependabot_rpt.sh karlpothast/ghas-npm-lab --json > alerts.json

Requires gh and jq. Authenticate with gh auth login, or set GH_TOKEN.
The token must have access to the repository and permission to read Dependabot
alerts (fine-grained token: Dependabot alerts: read; classic token: security_events).
This reads existing GitHub alerts; it does not scan local dependency files.
EOF
}

die() { printf 'Error: %s\n' "$*" >&2; exit 1; }

repo=''
state=open
json=false
while (($#)); do
    case "$1" in
        -h|--help) usage; exit 0 ;;
        --state)
            (($# >= 2)) || die '--state requires a value'
            state=$2
            shift 2
            ;;
        --json) json=true; shift ;;
        -*) die "Unknown option: $1 (see --help)" ;;
        *)
            [[ -z "$repo" ]] || die 'Specify only one OWNER/REPO'
            repo=$1
            shift
            ;;
    esac
done

case "$state" in
    open|closed|fixed|dismissed|auto_dismissed|all) ;;
    *) die "Invalid state: $state (see --help)" ;;
esac
for command in gh jq; do
    command -v "$command" >/dev/null 2>&1 || die "Required command not found: $command"
done

if [[ -z "$repo" ]]; then
    repo=$(gh repo view --json nameWithOwner --jq .nameWithOwner) ||
        die 'Cannot determine repository. Pass OWNER/REPO explicitly.'
fi
[[ "$repo" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] || die 'Repository must be OWNER/REPO'

# Omit the state filter so all supported states can be selected below.
# --paginate follows all Link headers; jq -s merges the separate page arrays.
if ! pages=$(gh api --method GET --paginate \
    -H 'Accept: application/vnd.github+json' \
    "repos/$repo/dependabot/alerts?per_page=100"); then
    die 'Could not read Dependabot alerts. Check authentication, repository access, and whether Dependabot alerts are enabled.'
fi
alerts=$(printf '%s\n' "$pages" | jq -s 'add // []')

printf '%s\n' "$alerts" | jq -r --arg state "$state" \
    --argjson json "$json" '
    def severity: .security_vulnerability.severity // .security_advisory.severity // "unknown";
    def rank: {critical: 0, high: 1, medium: 2, low: 3}[severity] // 4;
    def display_label:
        if . == "medium" then "Moderate"
        else ascii_upcase[0:1] + .[1:] end;
    def clean: tostring | gsub("[[:cntrl:]]"; " ");
    def closed: . == "fixed" or . == "dismissed" or . == "auto_dismissed";
    def app:
        (.dependency.manifest_path // "") | split("/")
        | if length == 1 then "*"
          elif (.[0] == "apps" or .[0] == "packages") and length > 2 then .[1]
          else .[0:-1] | join("/") end;
    def grid:
        . as $rows
        | [range(0; 6) as $i | [$rows[] | .[$i] | length] | max] as $widths
        | def border: "+" + ([$widths[] | "-" * (. + 2)] | join("+")) + "+";
        def row:
            . as $cells
            | "| " + ([range(0; 6) as $i
                | $cells[$i] + (" " * ($widths[$i] - ($cells[$i] | length)))]
                | join(" | ")) + " |";
        border, ($rows[0] | row), border, ($rows[1:][] | row), border;
    map(select(
        $state == "all" or .state == $state or
        ($state == "closed" and (.state | closed))
      ))
    | map(select(severity == "high" or severity == "critical"))
    | sort_by([rank, .created_at, .number])
    | group_by(rank) | map(sort_by([.created_at, .number]) | reverse) | add // []
    | if $json then .
      else
        [["app", "severity", "package", "version", "fix version", "cve-id"]] +
        [ .[] | [
            app,
            (severity | display_label),
            (.dependency.package.name // "unknown"),
            (.dependency.version_requirement // .security_vulnerability.vulnerable_version_range // "unknown"),
            (.security_vulnerability.first_patched_version.identifier // "N/A"),
            (.security_advisory.cve_id // "N/A")
          ] | map(clean)]
        | grid
      end
    '
