#!/bin/sh
# Publishes the DriverGate website to the VPS.
# Uses the ssh alias from ~/.ssh/config (default "hostinger"); no server address here.
# Only the six static site files are uploaded; visitors' files never reach the server.
set -eu
cd "$(dirname "$0")/.."
TARGET=${DRIVERGATE_TARGET:-hostinger}
DIR=drivergate   # under the deploy user's home on the server

sh web/build.sh

ssh "$TARGET" "mkdir -p $DIR/site"
rsync -a --delete \
  --include=index.html --include=styles.css --include=i18n.js --include=app.js \
  --include=engine.js --include=examples.js --exclude='*' \
  web/site/ "$TARGET:$DIR/site/"
rsync -a deploy/Caddyfile deploy/docker-compose.yml "$TARGET:$DIR/"

ssh "$TARGET" "cd $DIR \
  && docker run --rm -v \"\$PWD/Caddyfile:/etc/caddy/Caddyfile:ro\" caddy:2-alpine caddy validate --config /etc/caddy/Caddyfile >/dev/null \
  && docker compose up -d --force-recreate --wait \
  && sleep 1 \
  && curl -fsS -o /dev/null -w 'page %{http_code}, %{size_download} bytes\n' http://127.0.0.1:8080/ \
  && curl -fsS -o /dev/null -w 'engine %{http_code}, %{size_download} bytes\n' http://127.0.0.1:8080/engine.js"

echo "Deployed. Public address: http://drivergate.palebrick.tech:8080"
