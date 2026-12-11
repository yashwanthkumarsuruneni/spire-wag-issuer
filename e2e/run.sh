#!/bin/bash
# Runs inside a Linux container: real SPIRE server + agent, the WIP, the mock AS, and test workloads.
set -euo pipefail
cd /work/e2e
mkdir -p /opt/spire && tar -xzf bin/spire.tar.gz -C /opt/spire --strip-components=1
S=/opt/spire/bin/spire-server; A=/opt/spire/bin/spire-agent
SOCK=/tmp/spire-agent/public/api.sock
export SPIFFE_ENDPOINT_SOCKET=unix://$SOCK

echo "== starting SPIRE server"
$S run -config conf/server.conf & 
until $S healthcheck >/dev/null 2>&1; do sleep 0.5; done
TOKEN=$($S token generate -spiffeID spiffe://acme.example/node | awk '{print $2}')
mk() { $S entry create -parentID spiffe://acme.example/node -spiffeID "$1" -selector "unix:uid:$2" >/dev/null; echo "   entry $1 <- unix:uid:$2"; }
mk spiffe://acme.example/wag-issuer          1001
mk spiffe://acme.example/agent/7f3a9c        1002
mk spiffe://acme.example/ns/team-a/sa/billing 1003

echo "== starting SPIRE agent"
$A run -config conf/agent.conf -joinToken "$TOKEN" &
until $A healthcheck -socketPath $SOCK >/dev/null 2>&1; do sleep 0.5; done

echo "== starting mock AS, two mock MCP servers and the WIP"
bin/mockas &
bin/mockmcp -name tickets -resource https://mcp-tickets.internal -addr 127.0.0.1:7001 &
bin/mockmcp -name billing -resource https://mcp-billing.internal -addr 127.0.0.1:7002 &
setpriv --reuid=1001 --regid=1001 --clear-groups bin/issuer &
# Wait until the WIP and mock AS are listening. The WIP only opens :8443 once
# SPIRE has issued its SVID (the agent syncs registration entries periodically).
wait_port() { for _ in $(seq 120); do (echo >/dev/tcp/127.0.0.1/$1) 2>/dev/null && return; sleep 0.5; done; echo "port $1 never opened"; exit 1; }
wait_port 9090; wait_port 7001; wait_port 7002; wait_port 8443

as() { setpriv --reuid=$1 --regid=$1 --clear-groups "${@:2}"; }
echo; echo "== agent workload (uid 1002)"
r1=0; as 1002 bin/agentclient -mode=agent || r1=$?
echo; echo "== ordinary service (uid 1003)"
r2=0; as 1003 bin/agentclient -mode=nonagent || r2=$?
exit $((r1 + r2))
