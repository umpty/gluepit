#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
docker build --quiet -f lab/Dockerfile -t umpty-gluepit-lab .
docker run --rm --name umpty-gluepit-lab --cpus 3 --memory 2g --pids-limit 4096 --shm-size 256m --tmpfs /tmp:exec,size=512m --cap-drop ALL --security-opt no-new-privileges umpty-gluepit-lab
