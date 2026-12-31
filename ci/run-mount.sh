#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
export LC_ALL=C.UTF-8 LANG=C.UTF-8
ROOT="$1"; BUILDER="$2"
[[ $(id -u) == 0 && "$ROOT" =~ ^/tmp/t160-ci-setup-[a-zA-Z0-9]{8}$ && -d "$ROOT/package-stage/usr/lib/postgresql/16" && "$BUILDER" =~ ^[a-zA-Z0-9_-]+$ ]]
mount --bind "$ROOT/package-stage/usr/lib/postgresql/16" /usr/lib/postgresql/16
/usr/lib/postgresql/16/bin/postgres --version | grep -Ex 'postgres \(PostgreSQL\) 16\.16'
# Compile the official committed v0.6.0 source against exact mounted PG.
runuser -u "$BUILDER" -- env -i HOME="$ROOT" LANG=C.UTF-8 PATH=/usr/bin:/bin \
  make -C "$ROOT/vector" -j"$(nproc)" PG_CONFIG=/usr/lib/postgresql/16/bin/pg_config >"$ROOT/vector-make.log" 2>&1
env -i HOME="$ROOT" LANG=C.UTF-8 PATH=/usr/bin:/bin \
  make -C "$ROOT/vector" install PG_CONFIG=/usr/lib/postgresql/16/bin/pg_config >>"$ROOT/vector-make.log" 2>&1
# Ordinary actual UID must traverse and read the staged public binaries/share.
# Same cleared group context as the unchanged high joint supervisor.
pu="$(id -u ubuntu)"
gid="$(getent group nogroup | cut -d: -f3)"
[[ "$pu" =~ ^[0-9]+$ && "$gid" =~ ^[0-9]+$ && "$pu" != 0 && "$gid" != 0 ]]
pguser=(/usr/bin/setpriv --reuid "$pu" --regid "$gid" --clear-groups --no-new-privs)
"${pguser[@]}" /usr/lib/postgresql/16/bin/initdb --version | grep -Ex 'initdb \(PostgreSQL\) 16\.16'
"${pguser[@]}" /usr/lib/postgresql/16/bin/postgres --version | grep -Ex 'postgres \(PostgreSQL\) 16\.16'
shared=$(/usr/lib/postgresql/16/bin/pg_config --sharedir)
test "$shared" = /usr/lib/postgresql/16/share
"${pguser[@]}" /usr/bin/test -r "$shared/postgres.bki"
"${pguser[@]}" /usr/bin/test -r "$shared/extension/vector.control"
"${pguser[@]}" /usr/bin/test -r "$shared/extension/pg_trgm.control"
printf 'CI_ORDINARY_PG_INSTALL_TRAVERSAL_AND_SHARE PASS\n'
test "$(awk '/MemAvailable:/ {print int($2/1024)}' /proc/meminfo)" -ge 3584
printf 'CI_EXACT_PG_BUILD official_core_16.16 pgvector_commit_281d4fc pg_trgm PASS\n'
set +e
/usr/bin/python3.12 -I "$ROOT/joint/run_target160_final_joint.py" \
 --source-zip "$ROOT/Target160-1.5.0-COMPLETE-GATED-Full-Source.zip" \
 --vendor "$ROOT/vendor-v140-locked/vendor" --model "$ROOT/model" \
 --confirm TEST_FINAL_JOINT_ISOLATED_NO_PRODUCTION | tee "$ROOT/joint-supervisor-safe.log"
STATUS=${PIPESTATUS[0]}
set -e
# Only the supervisor's intentionally sanitized report, never raw child logs,
# credentials, database, generated TLS keys, synthetic attachment or fixture data.
# GitHub job logs are free and public. No artifact/cache upload.
python3.12 -I - "$ROOT/joint-supervisor-safe.log" "$STATUS" <<'PY'
import hashlib,json,os,pathlib,re,stat,sys
log=pathlib.Path(sys.argv[1]);status=int(sys.argv[2]);lines=log.read_text().splitlines()
reports=[m.group(1) for l in lines if (m:=re.fullmatch(r'Final report: (/tmp/t160-final-joint-[a-z0-9_]+/logs/report\.json) overall: [A-Z_]+',l))]
if not reports:
    print("TARGET160_SAFE_REPORT_NOT_CREATED",status);sys.exit(2)
assert len(reports)==1
p=pathlib.Path(reports[0]);s=p.lstat()
assert p.resolve()==p and stat.S_ISREG(s.st_mode) and s.st_uid==0 and stat.S_IMODE(s.st_mode)==0o600 and 0<s.st_size<=32768
raw=p.read_bytes();d=json.loads(raw)
assert type(d) is dict and d.get('source_sha256')=='9e4b891f3339243c76b36e911e47e90c22ddaf766ed1423eeab0bc7161399a36'
assert d.get('production_runtime_allowed') is False and d.get('full_joint_memory_floor_mib')==3584
assert d.get('network_namespace_isolated') is True and d.get('start_available_mib',0)>=3584
# Native PG failure classifier: only fixed labels/counts; no private log text,
# command lines, SQL or credentials from the ephemeral lab are ever emitted.
if d.get('failure',{}).get('safe_reason')=='isolated child failed: pg-init':
    q=p.parent/'pg-init.private.log'
    if q.exists():
        st=q.lstat()
        if q.resolve()==q and stat.S_ISREG(st.st_mode) and st.st_uid==0 and st.st_nlink==1 and stat.S_IMODE(st.st_mode)==0o600 and st.st_size<=2*1024*1024:
            t=q.read_text(errors='replace')
            rules={
                'permission_denied':r'permission denied',
                'missing_file_or_directory':r'no such file or directory',
                'shared_library_failure':r'error while loading shared libraries',
                'initdb_native_error':r'initdb: error:',
                'invalid_locale':r'invalid locale|locale .{0,80}not found',
                'disk_full':r'no space left|disk full',
                'program_access':r'could not (?:access|execute|find|open|read)',
                'operation_not_permitted':r'operation not permitted',
                'fatal':r'FATAL:', 'panic':r'PANIC:',
                'bootstrap_failure':r'bootstrap.{0,100}failed|child process exited',
            }
            print('TARGET160_PG_INIT_SAFE_CLASS',json.dumps({k:len(re.findall(v,t,re.I)) for k,v in rules.items()},sort_keys=True))
print("TARGET160_SAFE_REPORT_SHA256",hashlib.sha256(raw).hexdigest())
print("TARGET160_SAFE_REPORT_JSON",json.dumps(d,ensure_ascii=True,separators=(',',':')))
if status!=0 or d.get('overall')!='PASS_ISOLATED_SYNTHETIC_JOINT' or d.get('isolated_children_stopped') is not True:sys.exit(2)
PY
exit "$STATUS"
