#!/usr/bin/env bash
# Disposable GitHub-hosted Ubuntu public standard runner ONLY.
set -Eeuo pipefail
umask 077
export LC_ALL=C.UTF-8 LANG=C.UTF-8
export OMP_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1 MKL_NUM_THREADS=1
export HF_HUB_OFFLINE=1 TRANSFORMERS_OFFLINE=1 ORT_DISABLE_TELEMETRY=1
export PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_CONFIG_FILE=/dev/null
[[ ${GITHUB_ACTIONS:-} == true && ${GITHUB_REPOSITORY:-} == qimeng321/Target160Plus && ${GITHUB_REF:-} == refs/heads/target160-ci-approval-origin-e8c4-20261231 && ${RUNNER_OS:-} == Linux && ${RUNNER_ENVIRONMENT:-} == github-hosted ]]
[[ $(uname -m) == x86_64 ]]
. /etc/os-release
[[ "$ID" == ubuntu && "$VERSION_ID" == 24.04 ]]
/usr/bin/python3.12 -I -c 'import sys; assert sys.version_info[:3] == (3,12,3), "exact CPython 3.12.3 required"'
test "$(awk '/MemAvailable:/ {print int($2/1024)}' /proc/meminfo)" -ge 3584
test "$(df -Pm /tmp | awk 'NR==2 {print $4}')" -ge 4096
sudo -n true
# Test supported isolation primitives before provisioning. No public listener.
sudo -n unshare --mount --propagation private -- true
sudo -n unshare --net -- /usr/bin/python3.12 -I - <<'PY'
import os,socket,tempfile
assert [x[1] for x in socket.if_nameindex()]==['lo']
with tempfile.TemporaryDirectory(prefix='t160-ci-uds-') as d:
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as s:
        s.bind(d+'/socket')
PY
printf 'CI_PREFLIGHT exact_Ubuntu24.04 x86_64 CPython3.12.3 root_isolation PASS\n'
printf 'CI_CPU_COUNT %s\n' "$(nproc)"
awk '/MemTotal:|MemAvailable:/ {print "CI_"$0}' /proc/meminfo
ROOT="$(mktemp -d /tmp/t160-ci-setup-XXXXXXXX)"
ROOT="$(realpath "$ROOT")"
HERE="$(realpath "$(dirname "$0")")"
SRC="$ROOT/Target160-1.5.0-COMPLETE-GATED-Full-Source.zip"
TOOL="$ROOT/joint"
mkdir "$TOOL" "$ROOT/wheels" "$ROOT/model" "$ROOT/package-stage"
# Ordered fixed chunks; no arbitrary glob expansions can add an extra source file.
python3.12 -I - "$HERE" "$SRC" <<'PY'
import pathlib,sys,hashlib
root=pathlib.Path(sys.argv[1]);out=pathlib.Path(sys.argv[2]);parts=sorted(root.glob('source.part-*'))
assert len(parts)==20 and [p.name for p in parts]==[f'source.part-{i:02d}' for i in range(20)]
h=hashlib.sha256()
with out.open('xb') as f:
    for p in parts:
        b=p.read_bytes();h.update(b);f.write(b)
assert out.stat().st_size==3757549 and h.hexdigest()=='e8c4e075e0e1f95d79678b3b5efa09f066fcc153b5d6fb20a4a24e68c7442741'
PY
echo "6ab99fc26f8bc9fbc14c5096a4bb7eb34d0fc4467765050faf6bb00004b1bc45  $HERE/joint-tool.zip" | sha256sum -c -
unzip -q "$HERE/joint-tool.zip" -d "$TOOL"
(cd "$TOOL" && sha256sum -c SHA256SUMS.txt)
unzip -p "$SRC" target160/admin-v1/dependencies/install_offline.py >"$ROOT/install_offline.py"
unzip -p "$SRC" target160/admin-v1/dependencies/requirements.lock >"$ROOT/requirements.lock"
cp "$TOOL/base65-manifest.json" "$ROOT/manifest.json"
echo "0f4c3c55b0d6d36d4eca66bf8d93b75c39deca8c580d422059c0d749a82ad52e  $ROOT/manifest.json" | sha256sum -c -
# Official distro packages used only in this fresh ephemeral CI VM.
sudo -n apt-get -qq update
sudo -n env DEBIAN_FRONTEND=noninteractive apt-get -qq install -y --no-install-recommends build-essential bison flex libssl-dev libreadline-dev zlib1g-dev libicu-dev python3.12-venv curl unzip
/usr/bin/python3.12 -m venv "$ROOT/installer-venv"
# Download exact locked public artifacts only. No production credentials or data.
env -i PATH=/usr/bin:/bin HOME="$ROOT" LANG=C.UTF-8 PIP_CONFIG_FILE=/dev/null \
  "$ROOT/installer-venv/bin/python" -I -m pip --isolated --disable-pip-version-check download \
  --index-url https://pypi.org/simple --no-deps --only-binary=:all: --require-hashes \
  --dest "$ROOT/wheels" -r "$ROOT/requirements.lock"
"$ROOT/installer-venv/bin/python" -I "$ROOT/install_offline.py" install --wheels "$ROOT/wheels" --manifest "$ROOT/manifest.json" \
  --manifest-sha256 0f4c3c55b0d6d36d4eca66bf8d93b75c39deca8c580d422059c0d749a82ad52e --destination "$ROOT/vendor-v140-locked"
"$ROOT/installer-venv/bin/python" -I "$ROOT/install_offline.py" verify --wheels "$ROOT/wheels" --manifest "$ROOT/manifest.json" \
  --manifest-sha256 0f4c3c55b0d6d36d4eca66bf8d93b75c39deca8c580d422059c0d749a82ad52e --destination "$ROOT/vendor-v140-locked"
# Pin original MIT-licensed Qdrant BGE conversion revision and all seven byte hashes.
# The verifier is source-only and does not execute model data on download.
python3.12 -I - "$ROOT/model" <<'PY'
import hashlib,pathlib,subprocess,sys
dest=pathlib.Path(sys.argv[1]);rev='46fbe35fd4374a00fee7de77dfddaeb6dd6a2c59'
items={
'config.json':('9088751d39abbf86ec3d19ffca92ad62ad19075f7e59712e6c71217fa125d1d3',739),
'model_optimized.onnx':('1294ea4b6331115a353d81f96b85e8c8d7fdcc284453d5b2fab5b016230aad38',94781076),
'ort_config.json':('97e78d1d21c2eb719e865b018f17915df6a12ed987446eb7f3f3a783a5afb1e1',1234),
'special_tokens_map.json':('b6d346be366a7d1d48332dbc9fdf3bf8960b5d879522b7799ddba59e76237ee3',125),
'tokenizer.json':('48cea5d44424912a6fd1ea647bf4fe50b55ab8b1e5879c3275f80e339e8fae26',439125),
'tokenizer_config.json':('e6f3b96db926a37d4039995fbf5ad17de158dfb8f6343d607e4dbaad18d75f5a',367),
'vocab.txt':('45bbac6b341c319adc98a532532882e91a9cefc0329aa57bac9ae761c27b291c',109540)}
for n,(sha,size) in items.items():
    f=dest/n
    subprocess.run(['curl','-q','--silent','--show-error','--fail','--location','--proto','=https','--proto-redir','=https','--connect-timeout','15','--max-time','150','--retry','1','--max-filesize',str(max(size,4096)),'-o',str(f),f'https://huggingface.co/Qdrant/bge-small-zh-v1.5/resolve/{rev}/{n}'],check=True)
    with f.open('rb') as q:assert f.stat().st_size==size and hashlib.file_digest(q,'sha256').hexdigest()==sha
print('OFFICIAL_BGE_SEVEN_EXACT_BYTES PASS')
PY
# Build exact upstream PG16.16 when distro package revisions are unavailable;
# never silently use another core version. Root-owned staging mounted privately.
curl -q --silent --show-error --fail --location --proto '=https' --proto-redir '=https' --connect-timeout 15 --max-time 180 --retry 1 \
  -o "$ROOT/postgresql-16.16.tar.bz2" https://ftp.postgresql.org/pub/source/v16.16/postgresql-16.16.tar.bz2
echo "9d5cd8633043b75740d5d59749c6b7365e6aeb53c47098b1a5e80bb18f87881a  $ROOT/postgresql-16.16.tar.bz2" | sha256sum -c -
tar -xjf "$ROOT/postgresql-16.16.tar.bz2" -C "$ROOT"
(
  cd "$ROOT/postgresql-16.16"
  ./configure --prefix=/usr/lib/postgresql/16 --with-openssl >"$ROOT/pg-configure.log" 2>&1
  make -j"$(nproc)" >"$ROOT/pg-make.log" 2>&1
  make install DESTDIR="$ROOT/package-stage" >>"$ROOT/pg-make.log" 2>&1
  make -j"$(nproc)" -C contrib/pg_trgm >"$ROOT/pg-trgm.log" 2>&1
  make -C contrib/pg_trgm install DESTDIR="$ROOT/package-stage" >>"$ROOT/pg-trgm.log" 2>&1
)
env -i PATH=/usr/bin:/bin HOME="$ROOT" LANG=C.UTF-8 GIT_CONFIG_NOSYSTEM=1 GIT_TERMINAL_PROMPT=0 \
  git -c protocol.file.allow=never clone --quiet --depth 1 --branch v0.6.0 https://github.com/pgvector/pgvector.git "$ROOT/vector"
[[ "$(git -C "$ROOT/vector" rev-parse HEAD)" == 281d4fcf60e2f037fa09d62be2543bb4d7511f2b ]]
# Upstream make install uses mkdir -p, so our intentionally private umask
# makes all new public PG installation directories 0700. Normalize ONLY this
# freshly built public software subtree, never the private lab/state or host.
sudo -n chown -R root:root "$ROOT/package-stage"
sudo -n find "$ROOT/package-stage/usr/lib/postgresql/16" -type d -exec chmod 0755 {} +
sudo -n chmod -R go-w "$ROOT/package-stage"
# Fresh CI-only accounts, never an existing production identity.
! getent passwd ubuntu >/dev/null || { echo 'REFUSED existing ubuntu CI identity'; exit 2; }
! getent passwd target160-oauth >/dev/null || { echo 'REFUSED existing OAuth CI identity'; exit 2; }
sudo -n useradd --user-group --no-create-home --shell /usr/sbin/nologin ubuntu
sudo -n useradd --system --user-group --no-create-home --shell /usr/sbin/nologin target160-oauth
sudo -n mkdir -p /usr/lib/postgresql/16
# root mount namespace, not systemwide substitution. Keep real PG binary path
# required by unchanged joint tool and actual /proc identity checks.
sudo -n unshare --mount --propagation private -- /bin/bash "$HERE/run-mount.sh" "$ROOT" "$(id -un)"
