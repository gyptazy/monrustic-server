#!/bin/sh
# Builds the FreeBSD package of the server with pkg-create(8). Run on FreeBSD:
#
#   cargo build --release
#   sh packaging/freebsd/build-pkg.sh [binary] [output directory] [architecture]
#
# The architecture (amd64 or aarch64) is that of the binary, by default the one of this system;
# a binary cross-built for another architecture can be packaged as well. Writes
# monrustic-server-<version>-freebsd<major>-<arch>.pkg for the FreeBSD major version of this
# system; pkg only installs a package on the major version it was built for.
set -eu

cd "$(dirname "$0")/../.."
bin=${1:-target/release/monrustic-server}
out=${2:-dist}
version=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -n 1)
major=$(freebsd-version -u | cut -d. -f1)
arch=${3:-$(uname -p)}
etc=/usr/local/etc/monrustic

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
stage=$work/stage

install -d "$stage/usr/local/bin" "$stage$etc" "$stage$etc/plugins" \
    "$stage/usr/local/etc/rc.d" \
    "$stage/usr/local/share/doc/monrustic-server" \
    "$stage/var/lib/monrustic-server"
install -m 0755 "$bin" "$stage/usr/local/bin/monrustic-server"
install -m 0640 packaging/monrustic.yaml "$stage$etc/monrustic.yaml.sample"
install -m 0644 plugins/tcp_port.yaml "$stage$etc/plugins/tcp_port.yaml"
install -m 0755 plugins/check_tcp.sh "$stage$etc/plugins/check_tcp.sh"
install -m 0555 deploy/freebsd/monrustic_server "$stage/usr/local/etc/rc.d/monrustic_server"
install -m 0644 README.md "$stage/usr/local/share/doc/monrustic-server/README.md"

{
    echo "bin/monrustic-server"
    # Copied to monrustic.yaml by post-install, like the ports' @sample.
    echo "@(root,monrustic,0640) etc/monrustic/monrustic.yaml.sample"
    echo "@config etc/monrustic/plugins/tcp_port.yaml"
    echo "@(root,root,0755) etc/monrustic/plugins/check_tcp.sh"
    echo "etc/rc.d/monrustic_server"
    echo "share/doc/monrustic-server/README.md"
    echo "@dir(monrustic,monrustic,0750) /var/lib/monrustic-server"
} > "$work/plist"

cat > "$work/manifest" <<EOF
name: monrustic-server
version: "$version"
origin: net/monrustic-server
comment: "Monrustic monitoring server with web interface"
www: "https://monrustic.net"
maintainer: "gyptazy@gyptazy.com"
prefix: /usr/local
abi: "FreeBSD:$major:$arch"
licenselogic: single
licenses: [AGPLv3]
categories: [net]
desc: <<EOD
Self-hosted infrastructure monitoring server with web interface. Performs passive
checks (ICMP, DNS, NTP, HTTP/S, TLS, mail, databases, SSH, Proxmox, script
plugins) and receives reports from Monrustic agents for active monitoring.
Supports alerting by email and webhooks, LDAP/Active Directory and OpenID
Connect sign-in, and is backed by an SQLite database.
EOD
scripts: {
  pre-install: <<EOD
if ! pw groupshow monrustic >/dev/null 2>&1; then
    pw groupadd monrustic
fi
if ! pw usershow monrustic >/dev/null 2>&1; then
    pw useradd monrustic -g monrustic -d /var/lib/monrustic-server -s /usr/sbin/nologin -c "Monrustic server"
fi
EOD
  post-install: <<EOD
install -d -o monrustic -g monrustic -m 0750 /var/lib/monrustic-server
# The configuration is created from the sample once; an edited one is kept on upgrades.
if [ ! -f $etc/monrustic.yaml ]; then
    cp -p $etc/monrustic.yaml.sample $etc/monrustic.yaml
fi
EOD
  pre-deinstall: <<EOD
service monrustic_server onestop >/dev/null 2>&1 || true
# An unchanged configuration goes with the package; an edited one stays.
if cmp -s $etc/monrustic.yaml $etc/monrustic.yaml.sample; then
    rm -f $etc/monrustic.yaml
fi
EOD
}
messages: [
  { type: install, message: <<EOD
Enter the upstream configuration in $etc/monrustic.yaml, then start the server:

  sysrc monrustic_server_enable=YES
  service monrustic_server start

Open http://<this host>:8080 and sign in as admin. Retrieve the generated
password with:

  grep 'default admin' /var/log/messages

NOTE: secure_cookies is enabled in $etc/monrustic.yaml.
      Browsers only send the session cookie over HTTPS. If you are not
      using a TLS reverse proxy, set secure_cookies: false to allow
      plain HTTP access.
EOD
  },
  { type: upgrade, message: <<EOD
Restart a running server to use the new version:

  service monrustic_server restart
EOD
  }
]
EOF

mkdir -p "$out"
pkg create -M "$work/manifest" -p "$work/plist" -r "$stage" -o "$work"
mv "$work/monrustic-server-$version.pkg" "$out/monrustic-server-$version-freebsd$major-$arch.pkg"
echo "$out/monrustic-server-$version-freebsd$major-$arch.pkg"
