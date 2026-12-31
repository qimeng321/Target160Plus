#!/usr/bin/env bash
set -euo pipefail
umask 022
[[ $EUID == 0 && ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted ]] || { echo REFUSED_NOT_ISOLATED_HOSTED_ROOT; exit 2; }
[[ $(cat /proc/1/comm) == systemd && $(stat -fc %T /sys/fs/cgroup) == cgroup2fs ]] || { echo REFUSED_NO_SYSTEMD_CGROUP_V2; exit 2; }
[[ $# == 2 && $(id -u nobody) == 65534 && $(id -g nobody) == 65534 ]] || exit 2
src=$(realpath -e -- "$1"); vendor=$(realpath -e -- "$2")
[[ $(/usr/bin/python3 -c 'import sys;print(".".join(map(str,sys.version_info[:2])))') == 3.12 ]] || exit 2
for base in / /etc /etc/systemd /etc/systemd/system /usr /usr/bin; do
  [[ $(stat -c %u "$base") == 0 && $((8#$(stat -c %a "$base") & 022)) == 0 ]] || { echo "REFUSED_UNTRUSTED_HOST_PARENT $base"; exit 2; }
done
# GitHub hosted /opt may be runner-writable: create fixture beneath protected /etc only.
root=$(mktemp -d /etc/target160-runtime-FIXTURE-XXXXXXXX); chmod 0755 "$root"
nonce=${root##*-}; nonce=${nonce,,}; unit=target160-fixture-${nonce}.service; path=/etc/systemd/system/$unit
[[ ! -e $path && ! -L $path ]] || { rmdir "$root"; exit 2; }
created=0
cleanup(){ rc=$?; trap - EXIT; if [[ $created == 1 ]]; then systemctl stop "$unit" || true; rm -f -- "$path"; systemctl daemon-reload || true; fi; rm -rf -- "$root"; exit "$rc"; }; trap cleanup EXIT
install -m0644 -o root -g root "$src/target160_release_auth.py" "$src/target160_runtime_fs_fixture.py" "$src/test_runtime_fs_fixture.py" "$src/test_target160_release_auth_fixture.py" "$src/target160_runtime_guard.py" "$src/test_runtime_guard_fixture.py" "$root/"
[[ -z $(find "$vendor" ! -type d ! -type f -print -quit) ]] || exit 2
mkdir "$root/vendor"; cp -a -- "$vendor/." "$root/vendor/"; chown -R root:root "$root/vendor"; find "$root/vendor" -type d -exec chmod 0755 {} +; find "$root/vendor" -type f -exec chmod 0644 {} +
/usr/bin/python3 -I -B -c 'import sys,runpy;root=sys.argv[1];sys.path[:0]=[root,root+"/vendor"];sys.argv=[root+"/test_runtime_fs_fixture.py","--require-root"];runpy.run_path(sys.argv[0],run_name="__main__")' "$root"
/usr/bin/python3 -I -B -c 'import sys,runpy;root=sys.argv[1];sys.path[:0]=[root,root+"/vendor"];sys.argv=[root+"/test_target160_release_auth_fixture.py"];runpy.run_path(sys.argv[0],run_name="__main__")' "$root"
/usr/bin/python3 -I -B -c 'import sys,runpy;root=sys.argv[1];sys.path[:0]=[root,root+"/vendor"];sys.argv=[root+"/test_runtime_guard_fixture.py"];runpy.run_path(sys.argv[0],run_name="__main__")' "$root"
printf '%s\n' '{"fixture_only":true}' > "$root/role.json"; chown root:65534 "$root/role.json"; chmod 0640 "$root/role.json"
cat > "$root/check.py" <<'PY'
import sys,os
from pathlib import Path
root=str(Path(__file__).resolve().parent);sys.path[:0]=[root,root+'/vendor']
from target160_runtime_fs_fixture import actual_process_identity,role_binding,read_actual_machine,verify_runtime_formal,ReleaseDenied,sha,hex64
from cryptography import __version__ as cryptography_version
assert cryptography_version=='51.0.1';assert sys.flags.isolated and sys.dont_write_bytecode
p=actual_process_identity();assert p['uid']==p['gid']==65534 and p['unit'].startswith('target160-fixture-')
unit='/etc/systemd/system/'+p['unit'];cfg=root+'/role.json';entry=str(Path(__file__).resolve())
r,raw=role_binding(role_config_path=cfg,role_config_gid=65534,entrypoint_path=entry,unit_path=unit)
assert raw==b'{"fixture_only":true}\n' and sha(raw)==r['role_config_sha256']
assert all(hex64(r[k]) for k in ('unit_sha256','entrypoint_sha256','interpreter_sha256','role_config_sha256'));assert hex64(read_actual_machine())
try:role_binding(role_config_path=cfg,role_config_gid=65534,entrypoint_path=entry,unit_path=unit+'.wrong')
except ReleaseDenied:pass
else:raise AssertionError('wrong actual unit accepted')
try:verify_runtime_formal()
except ReleaseDenied:pass
else:raise AssertionError('formal runtime unexpectedly allowed')
print('PASS_ACTUAL_SYSTEMD_FIXTURE_ROLE_NO_PRODUCTION_ACTIVATION',flush=True)
PY
chmod 0644 "$root/check.py"; chown root:root "$root/check.py"
( set -C; cat > "$path" <<UNIT
[Unit]
Description=Target160 isolated runtime gate test fixture
[Service]
Type=oneshot
User=nobody
Group=nogroup
ExecStart=/usr/bin/python3 -I -B $root/check.py
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
RestrictAddressFamilies=AF_UNIX
CapabilityBoundingSet=
UMask=0077
TimeoutStartSec=60
UNIT
); created=1; chmod 0644 "$path"; chown root:root "$path"
systemctl daemon-reload
[[ $(systemctl show "$unit" -p FragmentPath --value) == "$path" && -z $(systemctl show "$unit" -p DropInPaths --value) ]] || exit 2
systemctl start "$unit" || { journalctl -u "$unit" -n 30 --no-pager; exit 1; }
[[ $(systemctl show "$unit" -p Result --value) == success && $(systemctl show "$unit" -p ExecMainStatus --value) == 0 ]] || exit 1
journalctl -u "$unit" -n 30 --no-pager -o cat | grep -F 'PASS_ACTUAL_SYSTEMD_FIXTURE_ROLE_NO_PRODUCTION_ACTIVATION'
echo PASS_REAL_ROOT_SYSTEMD_FIXTURE_NOT_PRODUCTION
