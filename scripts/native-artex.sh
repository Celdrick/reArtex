#!/usr/bin/env bash
# Rootless (no sudo) native ARTEX supervisor for a host checkout.
#
# Unlike the packaged ./start.sh (which expects ./artex beside it and Docker
# secret paths), this runs the static binary built in dist/ against the repo's
# own data/skills/secrets and a rootless PostgreSQL on 127.0.0.1:5433.
#
# Secrets are sourced from secrets/native.env (mode 0600, gitignored): inline
# DSNs are used on purpose because the ARTEX_*_DSN_FILE variants are
# read-and-burn unless they live under /run/secrets (not writable rootless).
#
# The rootless Postgres cluster (initdb'd as this user, no sudo) is started
# automatically before the app and left running across app restarts; manage it
# explicitly with the pg-* subcommands. Nothing here needs root.
#
# Usage:
#   scripts/native-artex.sh start       # ensure PG, then supervised app
#   scripts/native-artex.sh stop        # stop app supervisor (PG keeps running)
#   scripts/native-artex.sh restart
#   scripts/native-artex.sh status
#   scripts/native-artex.sh foreground  # app in foreground (PG still ensured)
#   scripts/native-artex.sh pg-start|pg-stop|pg-status
set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
BIN="$REPO/dist/artex-linux-amd64/artex"
ENV_FILE="$REPO/secrets/native.env"
AMBER_FILE="$REPO/secrets/amber.env"
RUN_DIR="$REPO/run"
LOG_DIR="$REPO/logs"
PIDFILE="$RUN_DIR/native-artex.pid"
CHILDPID="$RUN_DIR/native-artex.child"
LOGFILE="$LOG_DIR/native-artex.log"
RESTART_CODE=75
MAX_DELAY=60

# Rootless PostgreSQL 18 cluster (owned by this user).
PGBIN="${PGBIN:-/usr/lib/postgresql/18/bin}"
PGDATA="${PGDATA:-$HOME/.local/share/reartex-pg}"
PGPORT="${PGPORT:-5433}"
PGLOG="$PGDATA/server.log"

mkdir -p "$RUN_DIR" "$LOG_DIR"
[ -x "$BIN" ]      || { echo "[native] missing executable $BIN" >&2; exit 1; }
[ -f "$ENV_FILE" ] || { echo "[native] missing env file $ENV_FILE (chmod 600)" >&2; exit 1; }

# Load KEY=VALUE lines only; never `set -a` on anything executable. Runtime env
# first, then the optional amber worker/owner/curator tokens (compose env_file).
load_env() {
	local f
	for f in "$ENV_FILE" "$AMBER_FILE"; do
		[ -f "$f" ] || continue
		while IFS= read -r line || [ -n "$line" ]; do
			case "$line" in ''|'#'*) continue;; esac
			export "$line"
		done < "$f"
	done
}

is_alive() { [ -f "$1" ] && kill -0 "$(cat "$1" 2>/dev/null)" 2>/dev/null; }

# Drop pidfiles whose process is gone so a crashed/aborted run can't wedge start.
clear_stale() {
	local f
	for f in "$PIDFILE" "$CHILDPID"; do
		[ -f "$f" ] && is_alive "$f" || rm -f "$f"
	done
}

pg_status() {
	"$PGBIN/pg_ctl" -D "$PGDATA" status >/dev/null 2>&1
}

pg_start() {
	if pg_status; then echo "[native] PG already running on :$PGPORT"; return 0; fi
	[ -d "$PGDATA" ] || { echo "[native] PGDATA $PGDATA missing; initdb it first" >&2; exit 1; }
	echo "[native] starting rootless PostgreSQL ($PGDATA)…"
	"$PGBIN/pg_ctl" -D "$PGDATA" -l "$PGLOG" -w start
	for _ in $(seq 1 30); do
		"$PGBIN/pg_isready" -h 127.0.0.1 -p "$PGPORT" -q 2>/dev/null && { echo "[native] PG ready on :$PGPORT"; return 0; }
		sleep 1
	done
	echo "[native] PG did not become ready; see $PGLOG" >&2; return 1
}

pg_stop() {
	pg_status || { echo "[native] PG not running"; return 0; }
	"$PGBIN/pg_ctl" -D "$PGDATA" -m fast -w stop
	echo "[native] PG stopped"
}

stop_app() {
	if is_alive "$CHILDPID"; then kill -TERM "$(cat "$CHILDPID")" 2>/dev/null || true; fi
	if is_alive "$PIDFILE";  then kill -TERM "$(cat "$PIDFILE")"  2>/dev/null || true; fi
}

run_supervisor() {
	echo "$$" > "$PIDFILE"
	local stopping=0
	on_term() { stopping=1; if is_alive "$CHILDPID"; then kill -TERM "$(cat "$CHILDPID")" 2>/dev/null || true; fi; }
	trap on_term INT TERM
	local delay=1
	while :; do
		"$BIN" -addr 127.0.0.1:8787 -proxy 127.0.0.1:8788 -data "$REPO/data" &
		local child=$!
		echo "$child" > "$CHILDPID"
		wait "$child" || true
		local code=$?
		[ "$code" -gt 128 ] && { wait "$child" 2>/dev/null || true; code=$?; }
		if [ "$stopping" -eq 1 ]; then
			rm -f "$PIDFILE" "$CHILDPID"; echo "[native] stopped"; exit 0
		fi
		case "$code" in
			0) echo "[native] clean exit"; rm -f "$PIDFILE" "$CHILDPID"; exit 0;;
			"$RESTART_CODE") echo "[native] self-update restart"; delay=1;;
			*) echo "[native] crash code=$code, restart in ${delay}s" >&2
			   sleep "$delay"; delay=$((delay*2)); [ "$delay" -gt "$MAX_DELAY" ] && delay=$MAX_DELAY;;
		esac
	done
}

cmd="${1:-start}"
case "$cmd" in
	pg-start)  pg_start;;
	pg-stop)   pg_stop;;
	pg-status) pg_status && echo "[native] PG running on :$PGPORT" || { echo "[native] PG stopped"; exit 3; };;
	_supervise) load_env; run_supervisor;;
	start)
		clear_stale
		if is_alive "$PIDFILE"; then echo "[native] already running (pid $(cat "$PIDFILE"))"; exit 0; fi
		pg_start
		nohup "$0" _supervise >> "$LOGFILE" 2>&1 &
		sleep 2
		is_alive "$PIDFILE" && echo "[native] started (supervisor pid $(cat "$PIDFILE"), log $LOGFILE)" \
			|| { echo "[native] failed to start; see $LOGFILE" >&2; exit 1; }
		;;
	foreground) clear_stale; pg_start; load_env; run_supervisor;;
	stop) stop_app; sleep 1; clear_stale; echo "[native] app stopped (PG left running; use pg-stop to stop it)";;
	restart) stop_app; sleep 2; clear_stale; "$0" start;;
	status)
		pg_status && echo "[native] PG: running on :$PGPORT" || echo "[native] PG: STOPPED"
		if is_alive "$PIDFILE"; then
			echo "[native] app: running (supervisor $(cat "$PIDFILE"), child $(cat "$CHILDPID" 2>/dev/null || echo '?'))"
		else echo "[native] app: not running"; exit 3; fi
		;;
	*) echo "usage: $0 {start|stop|restart|status|foreground|pg-start|pg-stop|pg-status}" >&2; exit 2;;
esac
