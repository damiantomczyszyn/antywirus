#!/bin/bash
# status_obok.sh TREE PYTHON    protection without watchdog that has too many files to guard, and what `aegis status` next to it says
D=$(mktemp -d); mkdir -p $D/dane $D/Dokumenty; echo "{\"auto_update_on_start\": false, \"realtime_paths\": [\"$D/Dokumenty\"]}" > $D/dane/config.json
for i in $(seq 20); do mkdir $D/Dokumenty/$i; echo tresc > $D/Dokumenty/$i/umowa.txt; done
cat > $D/strzez.py <<'PY'
import sys
sys.path.insert(0, sys.argv.pop(1)); sys.modules["watchdog"] = None
from aegis.realtime import watcher
watcher.MOST_FILES = 5
from aegis import cli
sys.exit(cli.main(sys.argv[1:]))
PY
cd /tmp; $2 -u $D/strzez.py $1 --data-dir $D/dane realtime --duration 9 > $D/realtime.txt 2>&1 & sleep 5
echo "== aegis realtime:"; grep -n "za dużo" $D/realtime.txt | cut -c1-260 | sed "s#$D##g"
echo "== aegis status (kod wyjscia nizej):"; PYTHONPATH=$1 $2 -m aegis --data-dir $D/dane status 2>&1 | sed "s#$D##g" | cut -c1-200 | head -40; echo "kod ${PIPESTATUS[0]}"
echo "== aegis status --json:"; PYTHONPATH=$1 $2 -m aegis --data-dir $D/dane status --json 2>/dev/null | grep -n "uncovered\|za dużo\|Dokumenty" | sed "s#$D##g"
wait; rm -rf $D
