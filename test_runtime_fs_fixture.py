import argparse,base64,os,re,tempfile
from pathlib import Path
from target160_release_auth import (ReleaseDenied,ROLES,R_DIGESTS,R_BIND,SCHEMA,DOMAIN,canonical,sha)
from target160_runtime_fs_fixture import *
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
ap=argparse.ArgumentParser();ap.add_argument('--require-root',action='store_true');args=ap.parse_args()
if args.require_root and os.geteuid()!=0:raise SystemExit('REFUSED: root-FS fixture requires root; not executed')
uid=os.geteuid();gid=os.getegid();now=1700000000;count=0
def pass_(name):
    global count
    count+=1;print('PASS',name,flush=True)
def denied(name,f):
    try:f()
    except (ReleaseDenied,OSError):pass_(name)
    else:raise AssertionError('unexpected acceptance '+name)
assert cgroup_unit(b'0::/system.slice/target160-fixture.service\n')=='target160-fixture.service';pass_('strict cgroup2 parser')
for v in (b'0::/other.slice/target160-fixture.service\n',b'0::/system.slice/target160-fixture.service/child\n',b'0::/system.slice/target160-fixture.service\n1:cpu:/foo\n',b'0::/system.slice/target160-fixture.serviceX\n'):
    denied('wrong cgroup format',lambda v=v:cgroup_unit(v))
assert machine_digest(b'0123456789abcdef0123456789abcdef\n')==machine_digest(b'0123456789abcdef0123456789abcdef');pass_('canonical machine-id')
for v in (b'0'*32,b'G'*32,b'1'*31,b'1'*33,b'1'*32+b'\n\n'):denied('malformed machine-id',lambda v=v:machine_digest(v))
praw=Path('/proc/self/cgroup').read_bytes()
if not re.fullmatch(rb'0::/system\.slice/(target160-[a-z0-9_-]{1,96}\.service)\n?',praw):denied('actual kernel cgroup not expected service refused',actual_process_identity)
else:
    ident=actual_process_identity();assert ident['uid']==uid and ident['gid']==gid;pass_('actual kernel cgroup/uid read')
denied('formal runtime hard lock',verify_runtime_formal)
assert relpath('docs/25管理页面使用说明与验收.md');pass_('safe NFC Chinese relative file name')
for v in ('docs/e\u0301.md','docs/../secret','docs/a\\b','docs/a\n.md','docs/sp ace.md'):
    assert not relpath(v);pass_('unsafe Unicode or traversal rejected')
secret=Ed25519PrivateKey.generate();pub=secret.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)
def sign(p):return canonical({'schema':SCHEMA,'payload':p,'signature':base64.urlsafe_b64encode(secret.sign(DOMAIN+canonical(p))).decode().rstrip('='),'key_id':sha(pub)})
def write(p,b,mode=0o644):p.write_bytes(b);p.chmod(mode)
def h(k):return sha(k.encode())
with tempfile.TemporaryDirectory(prefix='target160-runtime-binding-FIXTURE-') as td:
    root=Path(td);source=root/'source';trust=root/'trust';source.mkdir(mode=0o755);trust.mkdir(mode=0o755);(source/'app').mkdir(mode=0o755);(source/'docs').mkdir(mode=0o755)
    write(source/'app'/'entry.py',b'fixture-safe code\n');write(source/'empty.py',b'');write(source/'docs'/'25管理页面使用说明与验收.md',b'safe documentation')
    files=sorted([{'path':'app/entry.py','sha256':sha(b'fixture-safe code\n'),'mode':0o644},{'path':'empty.py','sha256':sha(b''),'mode':0o644},{'path':'docs/25管理页面使用说明与验收.md','sha256':sha(b'safe documentation'),'mode':0o644}],key=lambda x:x['path'])
    raw=canonical({'schema':'target160-installed-inventory-v1','files':files});write(source/'manifest.json',raw)
    r={k:h(k) for k in R_DIGESTS};r.update(kind='RUNTIME_ACTIVATION',activation_id=h('fixture activation'),activation_epoch=12,activated_at=now-3600*24,scope='FULL',source_root='/opt/fixture',inventory_path='/opt/fixture/manifest.json',allowed_tools=sorted('fixture_tool_%02d'%x for x in range(44)),write_tools=sorted('fixture_tool_%02d'%x for x in range(17)))
    r['installed_inventory_sha256']=sha(raw);r['machine_id_sha256']=machine_digest(b'0123456789abcdef0123456789abcdef');r['roles']={}
    for j,role in enumerate(sorted(ROLES)):
        r['roles'][role]={'uid':100+j,'gid':200+j,'supplementary_gids':[300+j],'unit':'target160-'+role+'.service','unit_path':'/etc/systemd/system/target160-'+role+'.service','unit_sha256':h(role+'unit'),'interpreter_path':'/usr/bin/python3.12','interpreter_sha256':h('python'),'role_config_path':'/etc/fixture/'+role+'.json','role_config_sha256':h(role+'config'),'role_config_gid':200+j,'entrypoint_path':'/opt/fixture/'+role+'.py','entrypoint_sha256':h(role+'entry')}
    rb={k:r[k] for k in R_BIND};receipt=sign(r);s={'kind':'RUNTIME_STATE','activation_id':r['activation_id'],'activation_epoch':12,'machine_id_sha256':r['machine_id_sha256'],'activation_receipt_sha256':sha(receipt),'enabled':True,'updated_at':now-1};ledger={k:s[k] for k in ('activation_id','activation_epoch','activation_receipt_sha256')};ledger_raw=canonical(ledger)
    for name,b in [('ed25519.pub',pub),('activation.json',receipt),('runtime-state.json',sign(s)),('current-activation.json',ledger_raw)]:write(trust/name,b)
    fd=os.open(trust,os.O_RDONLY|os.O_DIRECTORY);sf=os.open(source,os.O_RDONLY|os.O_DIRECTORY)
    def V(**kw):
        params={'owner':uid,'group':gid,'role':'gateway','actual_role':r['roles']['gateway'],'actual_machine_sha256':r['machine_id_sha256'],'expected_release':rb,'now':now};params.update(kw);return verify_fixture_from_fd(fd,sf,**params)
    try:
        v,n=V();assert n==3 and v.role=='gateway';pass_('actual anchored FS inventory including Chinese document and signed fixture verify')
        write(source/'app'/'entry.py',b'tamper');denied('tampered code',V);write(source/'app'/'entry.py',b'fixture-safe code\n')
        write(source/'added.py',b'evil');denied('unlisted code',V);(source/'added.py').unlink()
        (source/'app'/'entry.py').chmod(0o666);denied('writable code',V);(source/'app'/'entry.py').chmod(0o644)
        (source/'app').chmod(0o777);denied('writable source parent',V);(source/'app').chmod(0o755)
        (source/'unlisted').mkdir();denied('unlisted directory',V);(source/'unlisted').rmdir()
        (source/'app'/'entry.py').unlink();denied('missing code',V);(source/'app'/'entry.py').symlink_to('../empty.py');denied('symlink code',V);(source/'app'/'entry.py').unlink();write(source/'app'/'entry.py',b'fixture-safe code\n')
        os.link(source/'app'/'entry.py',root/'other-hardlink');denied('multilink code',V);(root/'other-hardlink').unlink()
        (trust/'ed25519.pub').chmod(0o666);denied('writable anchor',V);(trust/'ed25519.pub').chmod(0o644)
        (trust/'current-activation.json').unlink();denied('missing independent ledger',V)
        write(trust/'current-activation.json',canonical({**ledger,'activation_epoch':13}));denied('restored old receipt and state vs newer independent ledger',V);write(trust/'current-activation.json',ledger_raw)
        write(trust/'runtime-state.json',sign({**s,'enabled':False}));denied('signed runtime revocation',V);write(trust/'runtime-state.json',sign(s))
        denied('incorrect role config binding',lambda:V(actual_role={**r['roles']['gateway'],'role_config_sha256':h('wrong')}))
        denied('wrong runtime machine',lambda:V(actual_machine_sha256=h('wrong')))
        denied('directory traversal',lambda:file_digest_relative(sf,'../trust/ed25519.pub',owner=uid))
        v,n=V();assert n==3;pass_('restored fixture verifies')
        if uid==0:
            child=os.fork()
            if child==0:
                try:
                    os.setgroups([65534]);os.setgid(65534);os.setuid(65534);assert os.geteuid()==65534 and V()[1]==3
                    try:bad=os.open('activation.json',os.O_WRONLY,dir_fd=fd);os.close(bad);os._exit(8)
                    except PermissionError:pass
                    try:bad=os.open('new-file',os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600,dir_fd=sf);os.close(bad);os._exit(9)
                    except PermissionError:pass
                    os._exit(0)
                except BaseException:os._exit(10)
            _,status=os.waitpid(child,0);assert os.waitstatus_to_exitcode(status)==0;pass_('real nonroot UID reads root-owned fixture but cannot replace receipt/tree')
        else:print('NOT_RUN real nonroot UID against root-owned fixture (requires separate root runner)',flush=True)
    finally:os.close(sf);os.close(fd)
print('PASS_FIXTURE_FS_ONLY',count,'actual_root_owner',uid==0,flush=True)
