#!/usr/bin/env bash
set -euo pipefail
umask 022
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted && ${GITHUB_REPOSITORY:-} == qimeng321/Target160Plus && ${GITHUB_REF:-} == refs/heads/target160-ci-pg-crossuid-fixture-20270101 ]]
[[ $(cat /proc/1/comm) == systemd && $(stat -fc %T /sys/fs/cgroup) == cgroup2fs ]]
. /etc/os-release
[[ $ID == ubuntu && $VERSION_ID == 24.04 && $(uname -m) == x86_64 ]]
[[ $(/usr/bin/python3.12 -c 'import sys;print(".".join(map(str,sys.version_info[:3])))') == 3.12.3 ]]
test "$(awk '/MemAvailable:/ {print int($2/1024)}' /proc/meminfo)" -ge 3584
test "$(df -Pm /tmp | awk 'NR==2 {print $4}')" -ge 4096
SRC=$(realpath fixture); (cd "$SRC" && sha256sum -c SHA256SUMS.txt)
sudo -n true; sudo -n unshare --net -- true
TMP=$(mktemp -d); chmod 0755 "$TMP"
F=$(sudo mktemp -d /etc/target160-crossuid-FIXTURE-XXXXXXXX)
P=$(sudo mktemp -d /etc/target160-pg-FIXTURE-XXXXXXXX)
U=t160u$(openssl rand -hex 6); own_u=0; own_pg=0
sudo chmod 0755 "$F" "$P"
cleanup(){ rc=$?; trap - EXIT; set +e; stopped=1
  if sudo test -f "$F/state/owned-unit.txt"; then
    unit=$(sudo cat "$F/state/owned-unit.txt")
    if [[ $unit =~ ^target160-crossuid-fixture-[0-9a-f]{16}\.service$ ]]; then
      # Exact randomly created fixture unit only; never act on existing services.
      load=$(sudo systemctl show "$unit" -p LoadState --value 2>/dev/null)
      active=$(sudo systemctl show "$unit" -p ActiveState --value 2>/dev/null)
      mainpid=$(sudo systemctl show "$unit" -p MainPID --value 2>/dev/null)
      if [[ ! ($load == not-found && $active == inactive && $mainpid == 0) ]]; then
        sudo systemctl stop "$unit" || stopped=0
      fi
      active=$(sudo systemctl show "$unit" -p ActiveState --value 2>/dev/null)
      mainpid=$(sudo systemctl show "$unit" -p MainPID --value 2>/dev/null)
      [[ $active == inactive && $mainpid == 0 ]] || stopped=0
      sudo test -e "$F/socket/.s.PGSQL.55432" && stopped=0
    else stopped=0; fi
  fi
  if [[ $stopped == 1 ]]; then
    if [[ $F == /etc/target160-crossuid-FIXTURE-* && $P == /etc/target160-pg-FIXTURE-* ]]; then sudo rm -rf -- "$F" "$P" || rc=2; else rc=2; fi
    if [[ $own_u == 1 ]]; then sudo userdel "$U" || rc=2; fi
    if [[ $own_pg == 1 ]]; then sudo userdel postgres || rc=2; fi
  else echo 'REFUSED_CLEANUP_LEAVE_PRIVATE_CI_FIXTURE'; rc=2; fi
  rm -rf -- "$TMP"; exit "$rc"; }
trap cleanup EXIT
! getent passwd "$U"; ! getent group "$U"; sudo useradd -U -M -s /usr/sbin/nologin "$U"; own_u=1
if ! getent passwd postgres >/dev/null; then ! getent group postgres; sudo useradd -r -U -M -s /usr/sbin/nologin postgres; own_pg=1; fi
sudo -n apt-get -qq update
sudo -n env DEBIAN_FRONTEND=noninteractive apt-get -qq install -y --no-install-recommends build-essential bison flex libssl-dev libreadline-dev zlib1g-dev libicu-dev python3.12-venv curl
curl -q --fail --silent --show-error --location --proto '=https' --proto-redir '=https' --max-redirs 3 --connect-timeout 15 --max-time 180 --output "$TMP/postgresql.tar.bz2" https://ftp.postgresql.org/pub/source/v16.16/postgresql-16.16.tar.bz2
printf '%s  %s\n' 9d5cd8633043b75740d5d59749c6b7365e6aeb53c47098b1a5e80bb18f87881a "$TMP/postgresql.tar.bz2" | sha256sum -c -
tar -xjf "$TMP/postgresql.tar.bz2" -C "$TMP"
(cd "$TMP/postgresql-16.16" && ./configure --prefix="$P" --with-openssl >"$TMP/configure.log" 2>&1 && make -j"$(nproc)" >"$TMP/make.log" 2>&1 && make install DESTDIR="$TMP/pg-stage" >"$TMP/install.log" 2>&1)
sudo cp -a -- "$TMP/pg-stage$P/." "$P/"; sudo chown -R root:root "$P"; sudo chmod -R go-w "$P"
/usr/bin/python3.12 -m venv "$TMP/installer"
"$TMP/installer/bin/python" -m pip --isolated download --index-url https://pypi.org/simple --require-hashes --only-binary=:all: --no-deps --dest "$TMP/wheels" -r "$SRC/locked-requirements.txt"
"$TMP/installer/bin/python" -m pip --isolated install --no-index --find-links "$TMP/wheels" --require-hashes --no-deps --only-binary=:all: --target "$TMP/vendor" -r "$SRC/locked-requirements.txt"
[[ -z $(find "$TMP/vendor" ! -type d ! -type f -print -quit) ]]
sudo install -m0644 -o root -g root "$SRC/resource_transaction_core.py" "$SRC/target160_release_auth.py" "$SRC/test_cross_uid_pg_ipc.py" "$F/"
sudo mkdir "$F/vendor"; sudo cp -a -- "$TMP/vendor/." "$F/vendor/"; sudo chown -R root:root "$F/vendor"; sudo find "$F/vendor" -type d -exec chmod 0755 {} +; sudo find "$F/vendor" -type f -exec chmod 0644 {} +
sudo --preserve-env=GITHUB_ACTIONS,RUNNER_ENVIRONMENT /usr/bin/python3.12 -I -B "$F/test_cross_uid_pg_ipc.py" --ci-fixture-only --user "$U" --pg-bin "$P/bin"
