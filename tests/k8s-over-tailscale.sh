#!/usr/bin/env bash
# Tests actions/k8s-over-tailscale/use-proxy.sh with the real kubectl and a stub curl.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
script=$PWD/actions/k8s-over-tailscale/use-proxy.sh
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/bin"; fails=0
# shellcheck disable=SC2016 # the stub expands these, not this script
printf '#!/bin/sh\necho "$*" >> "%s/curl.log"\n[ "${CURL_EXIT:-0}" = 0 ] || echo "curl: stub reason" >&2\nexit "${CURL_EXIT:-0}"\n' "$tmp" > "$tmp/bin/curl"; chmod +x "$tmp/bin/curl"
export PATH=$tmp/bin:$PATH KUBECONFIG=$tmp/config K8S_PROXY_WAIT=0 K8S_PROXY_ATTEMPTS=2
proxy=proxy.example.ts.net

config() { # $1: extra user flags. A second cluster proves that only the current one changes.
  rm -f "$KUBECONFIG" "$tmp/curl.log"
  echo fake-ca > "$tmp/ca"
  for c in other do-sfo3-k8s-1-31-1; do
    kubectl config set-cluster "$c" --server="https://$c.public.example" --certificate-authority="$tmp/ca" --embed-certs >/dev/null
    kubectl config set-credentials "$c-admin" "${@:---token=tok}" >/dev/null
    kubectl config set-context "$c" --cluster="$c" --user="$c-admin" --namespace=ns1 >/dev/null
  done
  kubectl config use-context do-sfo3-k8s-1-31-1 >/dev/null
}
get() { kubectl config view --raw --minify "${@:2}" -o jsonpath="$1"; }
check() { if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1: want '$3', got '$2'"; fails=$((fails+1)); fi; }
run() { out=$(K8S_PROXY_SERVER=$1 "$script" 2>&1); rc=$?; }

config; run "$proxy"
check "switches to the proxy" "$rc $(get '{.clusters[0].cluster.server}')" "0 https://$proxy"
check "drops the cluster CA" "$(get '{.clusters[0].cluster.certificate-authority-data}')" ""
check "keeps the token" "$(get '{.users[0].user.token}')" tok
check "keeps the namespace" "$(get '{.contexts[0].context.namespace}')" ns1
check "never skips TLS checks" "$(get '{.clusters[0].cluster.insecure-skip-tls-verify}')" ""
check "leaves other clusters alone" "$(get '{.clusters[0].cluster.server}' --context other)" https://other.public.example
run "$proxy"; check "is safe to run twice" "$rc $(get '{.clusters[0].cluster.server}')" "0 https://$proxy"

config; run ""
check "no server: changes nothing" "$rc $(get '{.clusters[0].cluster.server}')" "0 https://do-sfo3-k8s-1-31-1.public.example"
check "no server: says so" "$(grep -c 'public API address' <<<"$out")" 1

config; CURL_EXIT=6 run "$proxy"
check "unreachable proxy fails" "$rc $(grep -c '::error::Cannot reach' <<<"$out")" "1 1"
check "shows why it failed" "$(grep -c 'curl: stub reason' <<<"$out")" 1
check "retries before failing" "$(wc -l < "$tmp/curl.log" | tr -d ' ')" 2

echo fake > "$tmp/crt"; config --client-certificate="$tmp/crt" --client-key="$tmp/crt" --embed-certs; run "$proxy"
check "client certificate is refused" "$rc $(grep -c 'client certificate' <<<"$out")" "1 1"
check "refusal leaves the server alone" "$(get '{.clusters[0].cluster.server}')" https://do-sfo3-k8s-1-31-1.public.example

config; kubectl config set-cluster a.b --server=https://a.b.example >/dev/null; kubectl config set-context --current --cluster=a.b >/dev/null; run "$proxy"
check "dotted cluster name is refused" "$rc $(grep -c 'contains a dot' <<<"$out")" "1 1"
check "dotted name: server left alone" "$(get '{.clusters[0].cluster.server}')" https://a.b.example

rm -f "$KUBECONFIG"; run "$proxy"
check "missing kubeconfig fails" "$rc $(grep -c 'No current kubeconfig context' <<<"$out")" "1 1"
config; run 'https://proxy.example/x'
check "rejects a URL" "$rc $(grep -c 'bare host name' <<<"$out")" "1 1"

if [ "$fails" != 0 ]; then echo "$fails failed"; exit 1; fi
echo "all passed"
