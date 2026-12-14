#!/bin/bash
# Runs only inside the disposable Ubuntu guest, with no init system.
set -euo pipefail
trap 'touch failed' ERR
case "$1" in
    db) packages=(postgresql-16) ;;
    api) packages=(python3 postgresql-client-16) ;;
    web) packages=(python3) ;;
    *) exit 2 ;;
esac
chmod 644 ca.pem
rm -f /etc/resolv.conf
printf 'nameserver 192.0.2.1\noptions timeout:1 attempts:1\n' >/etc/resolv.conf
printf 'deb https://archive.ubuntu.com/ubuntu %s main\n' noble noble-updates noble-security >/etc/apt/sources.list
apt=(apt-get -o Dir::Etc::sourceparts=- -o Acquire::Languages=none
     -o Acquire::https::Proxy=http://192.0.2.1:3128/
     -o Acquire::https::CaInfo=/work/ca.pem -o Acquire::Retries=1
     -o APT::Update::Error-Mode=any)
"${apt[@]}" update
"${apt[@]}" -y --no-install-recommends --download-only install "${packages[@]}"
for f in /var/cache/apt/archives/*.deb; do dpkg-deb -x "$f" /; done
ldconfig
export PATH=/usr/lib/postgresql/16/bin:$PATH
if [[ "$1" == db ]]; then
    install -d -o nobody -m700 /work/pgdata
    as_db=(setpriv --reuid=nobody --regid=nogroup --clear-groups)
    "${as_db[@]}" initdb -U postgres -D /work/pgdata --no-locale --auth-local=trust --auth-host=scram-sha-256
    echo 'host postgres app 192.0.2.1/32 scram-sha-256' >>pgdata/pg_hba.conf
    "${as_db[@]}" pg_ctl -D /work/pgdata -l /work/pgdata/log -o '-k /work/pgdata -h 192.0.2.2' -w start
    psql -h /work/pgdata -U postgres -v ON_ERROR_STOP=1 <<SQL
CREATE TABLE orders(id integer PRIMARY KEY);
INSERT INTO orders VALUES (1);
CREATE ROLE app LOGIN PASSWORD '$(cat pass)';
GRANT SELECT ON orders TO app;
SQL
    rm pass
else
    python3 -c 'import socket, subprocess, http.server, http.client'
fi
touch ready
