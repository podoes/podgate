#!/bin/sh
# A request for a host the file source declares reaches the backend through podgate.
deadline=$(( $(date +%s) + 60 ))
until curl -fsS -H 'Host: app.e2e.test' "http://$PROVA_NODE_PROXY_HOST/" | grep -q podgate-e2e-backend; do
  [ "$(date +%s)" -lt "$deadline" ] || { echo "no answer from the backend through podgate in 60 s" >&2; exit 1; }
  sleep 2
done
