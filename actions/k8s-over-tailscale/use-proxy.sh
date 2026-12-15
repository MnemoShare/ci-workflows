#!/usr/bin/env bash
# Rewrites the current kubeconfig context's cluster to use the Kubernetes API proxy.
set -euo pipefail

server=${K8S_PROXY_SERVER:-}
if [ -z "$server" ]; then
  echo "::notice::No Kubernetes proxy is set: using the public API address"
  exit 0
fi
if ! [[ $server =~ ^[a-z0-9-]+(\.[a-z0-9-]+)+$ ]]; then
  echo "::error::The Kubernetes proxy must be a bare host name"
  exit 1
fi

# --minify fails when there is no current context, so a missing kubeconfig stops here.
if ! cluster=$(kubectl config view --minify -o jsonpath='{.clusters[0].name}') || [ -z "$cluster" ]; then
  echo "::error::No current kubeconfig context: run this step after the one that writes the kubeconfig"
  exit 1
fi

# "kubectl config unset" splits its argument on dots, so it would silently keep the CA.
if [[ $cluster == *.* ]]; then
  echo "::error::Cluster name '$cluster' contains a dot: rename it in the kubeconfig"
  exit 1
fi

# The proxy runs in noauth mode and does not forward client certificates, so such a
# kubeconfig would reach the API as an anonymous user.
cert=$(kubectl config view --minify --raw -o jsonpath='{.users[0].user.client-certificate-data}{.users[0].user.client-certificate}')
if [ -n "$cert" ]; then
  echo "::error::This kubeconfig uses a client certificate, which the proxy does not forward. Use a token."
  exit 1
fi

# The proxy's certificate is publicly trusted; the cluster's private CA would reject it.
kubectl config unset "clusters.$cluster.certificate-authority-data" >/dev/null
kubectl config unset "clusters.$cluster.certificate-authority" >/dev/null
kubectl config set-cluster "$cluster" --server="https://$server" >/dev/null

# A node that has just joined can take a few seconds to resolve tailnet names.
for attempt in $(seq 1 "${K8S_PROXY_ATTEMPTS:-12}"); do
  if reason=$(curl -fsS -o /dev/null --max-time 15 "https://$server/version" 2>&1); then
    echo "kubectl now uses https://$server"
    exit 0
  fi
  echo "Waiting for the Kubernetes proxy (attempt $attempt)"
  sleep "${K8S_PROXY_WAIT:-5}"
done
echo "::error::Cannot reach the Kubernetes proxy at $server over Tailscale: $reason"
exit 1
