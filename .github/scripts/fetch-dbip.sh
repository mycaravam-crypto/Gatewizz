#!/usr/bin/env bash
# Downloads the DB-IP Lite country and ASN databases (CC BY 4.0, https://db-ip.com) into the directory given as $1, as
# dbip-country-lite.mmdb and dbip-asn-lite.mmdb, plus DBIP-LICENSE.txt. DB-IP publishes a new month's files early in
# that month; until they appear the previous month's are used. DB-IP signs nothing, so the files are checked by
# opening them in the test suite (geo::tests::looks_up_real_databases, via GATEWIZZ_GEO_DIR).
set -euo pipefail
dir=${1:?usage: fetch-dbip.sh <dir>}
mkdir -p "$dir"
this=$(date -u +%Y-%m)
last=$(date -u -d "$(date -u +%Y-%m-15) -1 month" +%Y-%m)
for kind in country asn; do
  got=
  for month in "$this" "$last"; do
    if curl -fsSL --retry 3 -o "$dir/$kind.mmdb.gz" "https://download.db-ip.com/free/dbip-$kind-lite-$month.mmdb.gz"; then
      got=$month
      break
    fi
  done
  [ -n "$got" ] || { echo "no DB-IP Lite $kind database for $this or $last" >&2; exit 1; }
  gunzip -f "$dir/$kind.mmdb.gz"
  mv "$dir/$kind.mmdb" "$dir/dbip-$kind-lite.mmdb"
  echo "dbip-$kind-lite.mmdb ($got): $(wc -c < "$dir/dbip-$kind-lite.mmdb") bytes"
done
cat > "$dir/DBIP-LICENSE.txt" <<EOF
dbip-country-lite.mmdb and dbip-asn-lite.mmdb: IP Geolocation by DB-IP (https://db-ip.com), $got edition.
Licensed under the Creative Commons Attribution 4.0 International License:
https://creativecommons.org/licenses/by/4.0/
EOF
