#!/usr/bin/env bash
# Check-only pre-commit hook: reject commits that stage local-dev overrides or
# patched Cargo.lock / flake.lock artifacts. Never edits files or invokes cargo.
set -euo pipefail

repo="$(git rev-parse --show-toplevel)"
cd "$repo"

UPSTREAM_CRATES='^(ssh-mesh|mesh|mesh-api|mesh-cel|fval|frpc|fval-schema|fval-convert|fval-gen|micro-cel|quic-base|quic-link|quic-mux|quic-relay|quic-tools)$'

check_cargo_lock_stream() {
    local label="$1"
    awk -v path="$label" -v pat="$UPSTREAM_CRATES" '
        function flush_pkg() {
            if (in_pkg && pkg_name ~ pat && !has_source) {
                printf "pre-commit: %s: local-dev path entry for '\''%s'\'' (missing source)\n", path, pkg_name
                err = 1
            }
        }
        { gsub(/\r$/, "") }
        /^[[:space:]]*\[\[package\]\][[:space:]]*$/ {
            flush_pkg()
            in_pkg = 1
            pkg_name = ""
            has_source = 0
            next
        }
        /^[[:space:]]*\[\[patch\.unused\]\][[:space:]]*$/ {
            flush_pkg()
            in_pkg = 0
            if (!saw_unused) {
                printf "pre-commit: %s: contains [[patch.unused]] entries\n", path
                saw_unused = 1
            }
            err = 1
            next
        }
        /^[[:space:]]*\[\[/ {
            flush_pkg()
            in_pkg = 0
            next
        }
        in_pkg && /^name[[:space:]]*=[[:space:]]*"/ {
            split($0, parts, "\"")
            pkg_name = parts[2]
            next
        }
        in_pkg && /^source[[:space:]]*=/ {
            has_source = 1
            next
        }
        END {
            flush_pkg()
            exit err
        }
    '
}

dirty=0
while IFS= read -r path; do
    [ -n "$path" ] || continue
    case "$path" in
        Cargo.lock|*/Cargo.lock)
            if ! git show ":$path" | check_cargo_lock_stream "$path" >&2; then
                dirty=1
            fi
            ;;
        flake.lock|*/flake.lock)
            if git show ":$path" | grep -Eq '"type"[[:space:]]*:[[:space:]]*"path"|"url"[[:space:]]*:[[:space:]]*"(git\+)?file:|git\+file:'; then
                echo "pre-commit: $path: contains local path/file input overrides" >&2
                dirty=1
            fi
            ;;
        .cargo/config.toml|*/.cargo/config.toml)
            if git show ":$path" | grep -q '^# BEGIN LOCAL DEV OVERRIDE$'; then
                echo "pre-commit: $path: contains # BEGIN LOCAL DEV OVERRIDE" >&2
                dirty=1
            fi
            ;;
    esac
done < <(git diff --cached --name-only --diff-filter=ACM)

if [ "$dirty" -ne 0 ]; then
    echo "pre-commit: refusing commit with local-dev artifacts." >&2
    echo "pre-commit: run './scripts/dev-mode.sh off' and re-resolve or 'git checkout -- <lockfile>' before committing." >&2
    exit 1
fi
