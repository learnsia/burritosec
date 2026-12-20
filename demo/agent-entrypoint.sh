#!/usr/bin/env bash
# agent-entrypoint.sh - make multi_rvclient "just work" when the container
# starts, and stay connected.
#
# Why this wrapper exists:
#   multi_rvclient connects ONCE and then either (a) panics if the server
#   isn't up yet, or (b) exits when the connection drops. In a demo we want
#   the opposite: the agent should come up on its own, connect to the server,
#   and be visible in the dashboard/console the moment the stack is running -
#   and it should survive the server restarting.
#
# So this wrapper runs the agent and, if it ever exits (server not up yet, or
# the link dropped), reconnects after a short pause. That way the dashboard /
# console shows the agent the moment the stack is up, and it survives the
# server restarting.
#
# Why we DON'T probe the server's port first: a probe that connects and
# disconnects makes the server register a throwaway client with an empty name
# (visible as `Agent N identified as: -linux-...`) before the real agent
# arrives. Instead we let the agent itself retry - the only cost is a short
# "connecting..." line in THIS container's log during startup, while the
# server's console and the dashboard stay clean.
#
# Configure with environment variables (all optional):
#   SERVER_HOST  server address to connect to   (default: server)
#   SERVER_PORT  server TCP port                (default: 61179)
#   AGENT_NAME   name shown in the client list  (default: agent)
#   PSK          pre-shared key for auth        (default: none)
set -u

SERVER_HOST="${SERVER_HOST:-server}"
SERVER_PORT="${SERVER_PORT:-61179}"
AGENT_NAME="${AGENT_NAME:-agent}"
PSK="${PSK:-}"

EXTRA=()
if [ -n "$PSK" ]; then
    EXTRA+=(--psk "$PSK")
fi

echo "[agent-entrypoint] agent='${AGENT_NAME}' -> ${SERVER_HOST}:${SERVER_PORT}"

# Reconnect forever. A clean run never reaches the sleep - the agent blocks
# reading server commands until the link drops (or the server isn't up yet),
# then we loop back around. Retries are quick at first so the agent snaps to
# the server as soon as it is listening.
FIRST=1
while true; do
    if [ "$FIRST" = 1 ]; then
        echo "[agent-entrypoint] connecting as '${AGENT_NAME}' ..."
        FIRST=0
    fi
    multi_rvclient -i "$SERVER_HOST" --port "$SERVER_PORT" --agent "$AGENT_NAME" "${EXTRA[@]}" || true
    echo "[agent-entrypoint] '${AGENT_NAME}' disconnected from ${SERVER_HOST}:${SERVER_PORT}; reconnecting in 2s ..."
    sleep 2
done
