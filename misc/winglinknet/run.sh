#!/usr/bin/env bash
# A pretend Winglink network in Docker, all local.
#
# usage: run.sh <label> <headscale binary> <winglink binary> [stock tailscale binary]
#
# Network: one control server (our fork, dev-stack config, 198.18.0.0/15),
# two tailnets: flock-a (a1, a2) and flock-b (b1). Checks:
#   1. a1 and a2 see each other and ping over Winglink, by disco and by kernel ping
#   2. b1 is not a peer of a1, and a1 cannot reach it (isolation)
# With a stock tailscale binary, also side by side: s1 runs stock tailscaled
# (joined to a second control, 100.64.0.0/10, with peer s2) and winglinkd
# (joined to flock-a). Checks both reach their own peers, keep their own
# firewall chains (ts-* and wl-*), and that restarting or cleaning up one
# leaves the other working.
#
# Nothing leaves the Docker network: the DERP map names only a local derper.
# Build the binaries first (linux, for the Docker host's arch), e.g.:
#   CGO_ENABLED=0 go build -o bin/headscale ./cmd/headscale          # winglink-control
#   TAGS="$(cat winglink.tags)" ./build_dist.sh -o bin/winglink ./cmd/tailscaled
#   CGO_ENABLED=0 go build -o bin/derper ./cmd/derper                # or set DERPER=
#   TAGS=ts_include_cli ./build_dist.sh -o bin/tailscale ./cmd/tailscaled  # upstream checkout
#   docker build -t wltest-base misc/winglinknet
# Run it before and after an upstream sync, and once with new control and the
# old client (the rollout order). KEEP=1 leaves the containers up to look at.
set -u
label=$1 hs=$2 wl=$3 ts=${4:-}
here=$(cd "$(dirname "$0")" && pwd)
net=wlt-$label
fails=0
pass() { echo "PASS  $*"; }
fail() { echo "FAIL  $*"; fails=$((fails + 1)); }
dx() { docker exec "$@"; }

cleanup() {
  docker rm -f $(docker ps -aq --filter "label=wltest=$label") >/dev/null 2>&1
  docker network rm "$net" >/dev/null 2>&1
}
cleanup
[ -n "${KEEP:-}" ] || trap cleanup EXIT
oct=$(( $(printf '%s' "$label" | cksum | cut -d' ' -f1) % 200 + 30 ))
docker network create --subnet "172.31.$oct.0/24" "$net" >/dev/null
derper_ip=172.31.$oct.10
mkdir -p "$here/out"
sed "s#DERPER_IP#$derper_ip#" "$here/derp.yaml" > "$here/out/derp-$label.yaml"
# A local DERP relay and STUN server, plain HTTP (TS_DEBUG_USE_DERP_HTTP on clients).
docker run -d --name derper --hostname derper --network "$net" --ip "$derper_ip" --label "wltest=$label" \
  -v "${DERPER:-$here/bin/derper}:/usr/local/bin/derper:ro" wltest-base derper -dev >/dev/null

control() { # name prefix4 prefix6
  sed -e "s#CONTROL_NAME#$1#" -e "s#PREFIX_V4#$2#" -e "s#PREFIX_V6#$3#" "$here/control.yaml" > "$here/out/$1.yaml"
  docker run -d --name "$1" --hostname "$1" --network "$net" --label "wltest=$label" \
    -v "$hs:/usr/local/bin/headscale:ro" \
    -v "$here/out/$1.yaml:/etc/headscale/config.yaml:ro" \
    -v "$here/out/derp-$label.yaml:/etc/headscale/derp.yaml:ro" \
    wltest-base sh -c 'mkdir -p /var/lib/headscale /var/run/headscale && exec headscale serve' >/dev/null
  for _ in $(seq 60); do dx "$1" headscale health >/dev/null 2>&1 && return 0; sleep 1; done
  echo "control $1 did not start"; docker logs "$1" 2>&1 | tail -20; exit 1
}

key() { # control network
  dx "$1" headscale preauthkeys create --network "$2" --reusable -o json | jq -r '.key // .[0].key'
}

client() { # name binary-mounts...
  local name=$1; shift
  docker run -d --name "$name" --hostname "$name" --network "$net" --label "wltest=$label" \
    --cap-add NET_ADMIN --cap-add NET_RAW --device /dev/net/tun \
    --sysctl net.ipv6.conf.all.disable_ipv6=0 -e TS_DEBUG_USE_DERP_HTTP=1 "$@" wltest-base sleep infinity >/dev/null
}

wlstart() { # container
  dx -d "$1" sh -c 'mkdir -p /var/lib/winglink && exec winglinkd --statedir=/var/lib/winglink >/var/log/winglinkd.log 2>&1'
  for _ in $(seq 30); do dx "$1" winglink status --json >/dev/null 2>&1 && return 0
    dx "$1" winglink status 2>&1 | grep -q "Logged out\|NeedsLogin\|stopped" && return 0; sleep 1; done
}
wlup() { # container control key
  dx "$1" winglink up --login-server "http://$2:8080" --auth-key "$3" --hostname "$1" --accept-dns=false --timeout 60s
}
tsstart() {
  dx -d "$1" sh -c 'mkdir -p /var/lib/tailscale && exec tailscaled --statedir=/var/lib/tailscale >/var/log/tailscaled.log 2>&1'
  sleep 2
}
tsup() {
  dx "$1" tailscale up --login-server "http://$2:8080" --auth-key "$3" --hostname "$1" --accept-dns=false --timeout 60s
}
ip4() { dx "$1" "$2" ip -4 | head -1; }
peers() { dx "$1" "$2" status --json | jq -r '.Peer // {} | .[].HostName' | sort | tr '\n' ' '; }
pingok() { # container cli target-ip  (disco ping over the overlay, then a kernel ping)
  dx "$1" "$2" ping -c 10 --timeout 3s "$3" 2>&1 | grep -q "pong from" &&
    dx "$1" ping -c 2 -W 3 "$3" >/dev/null 2>&1
}
chains() { dx "$1" sh -c "{ nft list ruleset 2>/dev/null; iptables-save 2>/dev/null; } | grep -oE '(ts|wl)-[a-z]+' | sort -u | tr '\n' ' '"; }

mkdir -p "$here/out"
control ctl 198.18.0.0/15 fd2e:7c4a:9b10::/48
dx ctl headscale networks create --name flock-a >/dev/null || { echo "networks create failed"; exit 1; }
dx ctl headscale networks create --name flock-b >/dev/null
ka=$(key ctl flock-a); kb=$(key ctl flock-b)
[ -n "$ka" ] && [ -n "$kb" ] || { echo "no keys: $ka $kb"; exit 1; }

wlmount=(-v "$wl:/usr/local/bin/winglink:ro" -v "$wl:/usr/local/bin/winglinkd:ro")
for c in a1 a2 b1; do client $c "${wlmount[@]}"; wlstart $c; done
for c in a1 a2; do wlup $c ctl "$ka" >/dev/null 2>&1 || fail "$c up"; done
wlup b1 ctl "$kb" >/dev/null 2>&1 || fail "b1 up"

ipa2=$(ip4 a2 winglink); ipb1=$(ip4 b1 winglink)
echo "a1=$(ip4 a1 winglink) a2=$ipa2 b1=$ipb1 ($(dx a1 winglink version | head -1))"
case "$ipa2" in 198.1[89].*) pass "addresses in 198.18.0.0/15" ;; *) fail "a2 address $ipa2 not in 198.18.0.0/15" ;; esac
sleep 3
p=$(peers a1 winglink); [ "$p" = "a2 " ] && pass "a1 peers: $p" || fail "a1 peers: '$p', want 'a2 '"
p=$(peers b1 winglink); [ -z "$p" ] && pass "b1 has no peers" || fail "b1 peers: '$p', want none"
pingok a1 winglink "$ipa2" && pass "a1 -> a2 over Winglink" || fail "a1 -> a2 over Winglink"
dx a1 ping -c 2 -W 2 "$ipb1" >/dev/null 2>&1 && fail "a1 reached b1 across tailnets" || pass "a1 cannot reach b1"
dx a1 ip link show winglink0 >/dev/null 2>&1 && pass "interface winglink0" || fail "no winglink0"
c=$(chains a1); case "$c" in *wl-*) pass "a1 chains: $c" ;; *) fail "a1 has no wl- chains: '$c'" ;; esac

if [ -n "$ts" ]; then
  control ctl2 100.64.0.0/10 fd7a:115c:a1e0::/48
  dx ctl2 headscale users create stock >/dev/null
  k2=$(dx ctl2 headscale preauthkeys create --user stock --reusable -o json | jq -r '.key // .[0].key')
  tsmount=(-v "$ts:/usr/local/bin/tailscale:ro" -v "$ts:/usr/local/bin/tailscaled:ro")
  client s1 "${tsmount[@]}" "${wlmount[@]}"; client s2 "${tsmount[@]}"
  for c in s1 s2; do tsstart $c; tsup $c ctl2 "$k2" >/dev/null 2>&1 || fail "$c stock up"; done
  wlstart s1; wlup s1 ctl "$ka" >/dev/null 2>&1 || fail "s1 winglink up"
  ips2=$(ip4 s2 tailscale); ipa1=$(ip4 a1 winglink)
  echo "s1: tailscale=$(ip4 s1 tailscale) ($(dx s1 tailscale version | head -1)) winglink=$(ip4 s1 winglink)"
  sleep 3
  side() { # tag
    pingok s1 tailscale "$ips2" && pass "$1: s1 -> s2 over Tailscale" || fail "$1: s1 -> s2 over Tailscale"
    pingok s1 winglink "$ipa1" && pass "$1: s1 -> a1 over Winglink" || fail "$1: s1 -> a1 over Winglink"
    c=$(chains s1); case "$c" in *ts-*wl-*) pass "$1: s1 chains: $c" ;; *) fail "$1: s1 chains '$c', want ts-* and wl-*" ;; esac
    dx s1 ip link show tailscale0 >/dev/null 2>&1 && dx s1 ip link show winglink0 >/dev/null 2>&1 &&
      pass "$1: both interfaces" || fail "$1: interfaces missing"
  }
  side "both up"
  dx s1 pkill -x winglinkd; sleep 2; dx s1 winglinkd --cleanup >/dev/null 2>&1
  pingok s1 tailscale "$ips2" && pass "winglink stopped and cleaned up: Tailscale still works" || fail "winglink cleanup broke Tailscale"
  c=$(chains s1); case "$c" in *ts-*) pass "ts- chains kept: $c" ;; *) fail "winglink cleanup removed ts- chains: '$c'" ;; esac
  wlstart s1; sleep 5
  side "winglink restarted"
  dx s1 pkill -x tailscaled; sleep 2; dx s1 tailscaled --cleanup >/dev/null 2>&1
  pingok s1 winglink "$ipa1" && pass "tailscale stopped and cleaned up: Winglink still works" || fail "tailscale cleanup broke Winglink"
  c=$(chains s1); case "$c" in *wl-*) pass "wl- chains kept: $c" ;; *) fail "tailscale cleanup removed wl- chains: '$c'" ;; esac
  tsstart s1; sleep 5
  side "tailscale restarted"
fi

echo "== $label: $fails failure(s)"
[ "$fails" -eq 0 ]
