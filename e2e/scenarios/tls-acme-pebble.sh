#!/bin/sh
# podgate orders a certificate from pebble through the provider's ACME broker and serves it.
# pebble signs with a root of its own that changes on every start, so the root is fetched from
# its management port (which the lab's CA vouches for) and trusted for the request.
root=$(mktemp)
deadline=$(( $(date +%s) + 300 ))
until curl -fsS --cacert /etc/podgate-e2e/pebble-ca.pem https://acme.test:15000/roots/0 -o "$root" &&
  curl -fsS --cacert "$root" --resolve "app.e2e.test:443:$PROVA_NODE_PROXY_IP" https://app.e2e.test/ | grep -q podgate-e2e-backend; do
  [ "$(date +%s)" -lt "$deadline" ] || { echo "no certificate served within 300 s" >&2; exit 1; }
  sleep 5
done
