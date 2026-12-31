#!/usr/bin/env python3
from __future__ import annotations
import argparse,base64,hashlib,json,os,pwd,re,secrets,signal,socket,stat,subprocess,sys,time
from pathlib import Path
HERE=Path(__file__).resolve().parent

def need(v,code):
    if not v: raise RuntimeError(code)
def trusted(p,is_dir):
    p=Path(p);need(p.is_absolute() and p.resolve(strict=True)==p,'canonical path')
    for q in reversed([p,*p.parents]):
        s=q.lstat();need(s.st_uid==0 and s.st_gid==0 and not s.st_mode&0o022,'unsafe path ownership')
        need(stat.S_ISDIR(s.st_mode) if q!=p or is_dir else stat.S_ISREG(s.st_mode) and s.st_nlink==1,'unsafe path type')
    return p
need(sys.flags.isolated and sys.dont_write_bytecode and sys.version_info[:3]==(3,12,3),'exact isolated Python runtime')
need(HERE.parent==Path('/etc') and HERE.name.startswith('target160-crossuid-FIXTURE-'),'disposable fixture tool path')
trusted(HERE,True);trusted(HERE/'vendor',True);trusted(HERE/'test_cross_uid_pg_ipc.py',False)
for name,h in [('resource_transaction_core.py','4c09365a9e9bd9f0912d3d63cd329c02cfe5d5b55a6e09495dfa26bc4b1b98af'),('target160_release_auth.py','0167aa353ba00bf9db91998fd5bba9da22e56bba98ac8b7dbe2e379b2d0b3baa')]:
    need(hashlib.sha256(trusted(HERE/name,False).read_bytes()).hexdigest()==h,'pinned module hash')
sys.path[:0]=[str(HERE),str(HERE/'vendor')]
import resource_transaction_core as C,target160_release_auth as G,psycopg
from psycopg.rows import dict_row
from cryptography import __version__ as crypto_version
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
need(crypto_version=='51.0.1' and psycopg.__version__=='3.3.11' and psycopg.pq.__impl__=='binary','locked dependency versions')
need(C.FULL_JOINT_FLOOR==3584 and C.RESOURCE=={'start_MiB':2560,'reserve_MiB':1024,'process_tree_RSS_cap_MiB':512,'swap_delta_cap_MiB':256,'transaction_work_timeout_seconds':120},'existing resource gates unchanged')
PYTHON='/usr/bin/python3.12'; PORT=55432; DB='target160_crossuid_fixture'
EMPTY={'attempts':[{'id':1,'marker':'fixture-baseline','permit_digest':'0'*64}],'receipts':[]}
COLS=[{'table_name':t,'column_name':n,'data_type':ty,'is_nullable':'NO'} for t,cs in [('attempt_fixture',[('id','bigint'),('marker','text'),('permit_digest','text')]),('fixture_receipts',[('version','text'),('permit_digest','text')])] for n,ty in cs]
PROJECTION={'catalog_sha256':C.digest(COLS),'table_counts':{'public.attempt_fixture':2,'public.fixture_receipts':1},'sequence_count':0,'registered_versions':['fixture_v1'],'applied_count':1}

def namespace(pid='self'):return os.readlink(f'/proc/{pid}/ns/net')
def sock_id(p):
    s=p.lstat();need(p.resolve()==p and stat.S_ISSOCK(s.st_mode),'real filesystem unix socket');return {'dev':s.st_dev,'ino':s.st_ino,'uid':s.st_uid}
def snap(c):return {'attempts':c.execute('SELECT id,marker,permit_digest FROM attempt_fixture ORDER BY id').fetchall(),'receipts':c.execute('SELECT version,permit_digest FROM fixture_receipts ORDER BY version').fetchall()}
def committed(h):return {'attempts':EMPTY['attempts']+[{'id':2,'marker':'fixture-committed','permit_digest':h}],'receipts':[{'version':'fixture_v1','permit_digest':h}]}
def projection(c):
    cols=c.execute("SELECT table_name,column_name,data_type,is_nullable FROM information_schema.columns WHERE table_schema='public' AND table_name IN ('attempt_fixture','fixture_receipts') ORDER BY table_name,ordinal_position").fetchall()
    n=c.execute("SELECT count(*) n FROM pg_sequences WHERE schemaname='public'").fetchone()['n']
    a=snap(c);return {'catalog_sha256':C.digest(cols),'table_counts':{'public.attempt_fixture':len(a['attempts']),'public.fixture_receipts':len(a['receipts'])},'sequence_count':n,'registered_versions':[x['version'] for x in a['receipts']],'applied_count':len(a['receipts'])}
def machine():
    raw=Path('/etc/machine-id').read_bytes().rstrip(b'\n');need(re.fullmatch(b'[0-9a-f]{32}',raw) and raw!=b'0'*32,'actual machine id')
    return hashlib.sha256(b'Target160 host identity v1\0'+raw).hexdigest()
def pubkey(k):return k.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)
def permit(key,projection_sha):
    now=int(time.time());p={k:G.sha(('SYNTHETIC-FIXTURE-ONLY-NOT-A-PRODUCTION-REPORT:'+k).encode()) for k in G.M_DIGESTS}
    p.update(kind='MAINTENANCE_COMMIT',permit_id=secrets.token_hex(32),window_id='crossuid-fixture-'+secrets.token_hex(8),scope='FULL',approved_operations=['MIGRATE_COMMIT'],approved_at=now,not_before=now,expires_at=now+300,machine_id_sha256=machine(),prepared_summary_sha256=projection_sha,raw_state_sha256=C.digest(EMPTY),canonical_state_sha256=C.digest(EMPTY))
    public=pubkey(key);raw=G.canonical({'schema':G.SCHEMA,'payload':p,'signature':base64.urlsafe_b64encode(key.sign(G.DOMAIN+G.canonical(p))).decode().rstrip('='),'key_id':G.sha(public)})
    return raw,{k:p[k] for k in G.M_BIND}
def rejected(fn):
    try:fn()
    except G.ReleaseDenied:return True
    return False

def child(a):
    c=None;channel=None
    try:
        u=pwd.getpwnam(a.user);need(re.fullmatch(r't160u[0-9a-f]{12}',a.user) and u.pw_uid>0 and os.getuid()==os.geteuid()==u.pw_uid and os.getgid()==os.getegid()==u.pw_gid and os.getgroups()==[] and os.getppid()==a.parent,'actual ordinary child identity')
        need({n for _,n in socket.if_nameindex()}=={'lo'},'actual child isolated network interfaces')
        channel=C.Channel(socket.socket(fileno=a.fd),(a.parent,0,a.parent_gid),a.nonce)
        k,b=channel.recv(10);need(k=='BOOT' and set(b)=={'mode','authorization_sha256','root_net','socket_identity'} and b['mode'] in ('readback','transaction') and C.HEX.fullmatch(b['authorization_sha256']) and namespace()!=b['root_net'],'boot and isolated child network identity')
        sp=HERE/'socket'/f'.s.PGSQL.{PORT}';need(sock_id(sp)==b['socket_identity'],'child expected kernel socket identity')
        c=psycopg.connect(host=str(sp.parent),port=PORT,dbname=DB,user=a.user,connect_timeout=5,autocommit=True,row_factory=dict_row)
        r=c.execute('SELECT current_database() db,current_user usr,inet_server_addr() IS NULL local,pg_backend_pid() pid,current_setting(\'server_version_num\') ver').fetchone()
        need(r=={'db':DB,'usr':a.user,'local':True,'pid':c.info.backend_pid,'ver':'160016'} and c.info.host==str(sp.parent) and int(c.info.port)==PORT,'actual peer postgres connection')
        C.role_strict(c);channel.send('HELLO',{'backend_pid':r['pid'],'connection_local':True,'child_net':namespace(),'socket_identity':sock_id(sp)})
        k,att=channel.recv(10);need(k=='ATTEST' and set(att)=={'backend_pid','socket_identity','postgres_uid','backend_start_ticks'} and att['backend_pid']==r['pid'] and att['socket_identity']==sock_id(sp) and att['postgres_uid']!=u.pw_uid,'actual root kernel attestation')
        c.execute('BEGIN READ ONLY' if b['mode']=='readback' else 'BEGIN')
        c.execute("SET LOCAL statement_timeout='20s'");C.canonical_local(c);C.role_strict(c)
        actual=snap(c)
        if b['mode']=='readback':
            need(c.execute("SELECT current_setting('transaction_read_only') ro").fetchone()['ro']=='on','readonly snapshot');c.rollback();channel.send('READBACK',actual);return 0
        need(actual==EMPTY,'exact synthetic prestate')
        auth=b['authorization_sha256'];need(c.execute('INSERT INTO attempt_fixture VALUES (2,%s,%s)',('fixture-committed',auth)).rowcount==1,'actual attempt insert');need(c.execute('INSERT INTO fixture_receipts VALUES (%s,%s)',('fixture_v1',auth)).rowcount==1,'actual receipt insert')
        need(snap(c)==committed(auth),'actual prepared transaction rows')
        prepared={**projection(c),'raw_state_sha256':C.digest(actual),'canonical_state_sha256':C.digest(actual),'canonical_post_state_sha256':C.digest(snap(c))}
        channel.send('PREPARED',prepared)
        k,decision=channel.recv(30)
        expected={'authorization_sha256':auth,'prepared_sha256':C.digest(prepared),'backend_pid':r['pid']}
        need(k in ('COMMIT','CANCEL') and decision==expected and sock_id(sp)==b['socket_identity'],'exact authenticated final decision')
        if k=='CANCEL':c.rollback();channel.send('ABORTED',{'prepared_sha256':C.digest(prepared)});return 0
        c.commit();channel.send('COMMITTED',{'prepared_sha256':C.digest(prepared)});return 0
    except BaseException as e:
        if c is not None:
            try:c.rollback()
            except Exception:pass
        if channel is not None:
            try:channel.send('ERROR',{'type':type(e).__name__,'sqlstate':getattr(e,'sqlstate',None)})
            except Exception:pass
        return 2
    finally:
        if c is not None:c.close()
        if channel is not None:channel.close()

def command(args,timeout=20):
    p=subprocess.run(list(map(str,args)),stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,encoding='utf-8',errors='replace',timeout=timeout,cwd=HERE,env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LANG':'C.UTF-8','LC_ALL':'C.UTF-8','HOME':'/nonexistent','PGPASSFILE':'/dev/null'})
    need(p.returncode==0,'fixture command failed: '+Path(str(args[0])).name);return p.stdout

def show(unit):
    proc=subprocess.run(['/usr/bin/systemctl','show',unit,'-p','LoadState','-p','ActiveState','-p','MainPID','-p','User','-p','Group','-p','PrivateNetwork','-p','ControlGroup'],stdin=subprocess.DEVNULL,capture_output=True,text=True,timeout=10,env={'PATH':'/usr/bin:/bin','LANG':'C.UTF-8'})
    d=dict(x.split('=',1) for x in proc.stdout.splitlines() if '=' in x)
    need(set(d)=={'LoadState','ActiveState','MainPID','User','Group','PrivateNetwork','ControlGroup'},'exact systemd properties')
    need(proc.returncode==0 or (d['LoadState']=='not-found' and d['ActiveState']=='inactive' and d['MainPID']=='0'),'systemd properties unavailable')
    return d

def secure_pg_main(unit,pg,exe):
    s=show(unit);need(s['ActiveState']=='active' and s['User']=='postgres' and s['PrivateNetwork']=='yes' and int(s['MainPID'])>1,'actual transient systemd postgres identity')
    m=C.process(int(s['MainPID']));need(m['uid']==m['euid']==pg.pw_uid and m['gid']==pg.pw_gid and m['exe']==str(exe) and m['ppid']==1,'actual postmaster kernel identity')
    need(s['ControlGroup'] and s['ControlGroup'].endswith('/'+unit) and Path(f"/proc/{m['pid']}/cgroup").read_text().strip()=='0::'+s['ControlGroup'],'actual postgres systemd cgroup')
    need(namespace(m['pid'])!=namespace(),'actual postgres private network')
    return m

def child_call(mode,auth,unit,pg,exe,user,decision=None,key=None,raw=None,binding=None,reservation_dir=None,marker_label=None):
    initial=C.memory();started=time.monotonic();need(initial[0]>=C.RESOURCE['start_MiB'],'resource start floor')
    main=secure_pg_main(unit,pg,exe);sp=HERE/'socket'/f'.s.PGSQL.{PORT}';sid=sock_id(sp);need(sid['uid']==pg.pw_uid,'actual postgres-owned socket')
    root_net=namespace();a,b=C.make_pair();nonce=secrets.token_hex(32);q=None;ch=None;backend=None;j=None;state=None;peak=0.;minimum=initial[0];maxswap=0.
    def metric():
        nonlocal peak,minimum,maxswap
        av,sw=C.memory();rss=C.process(os.getpid())['rss_MiB']
        if q is not None and q.poll() is None:rss+=C.process(q.pid)['rss_MiB']
        if backend is not None and C.same_process(backend):rss+=C.process(backend['pid'])['rss_MiB']
        elapsed=time.monotonic()-started;need(elapsed<55,'fixture round bounded deadline')
        C.budget(start=initial[0],available=av,rss=rss,swap=max(0.,sw-initial[1]),elapsed=elapsed);peak=max(peak,rss);minimum=min(minimum,av);maxswap=max(maxswap,max(0.,sw-initial[1]))
    def recv(kind):
        while True:
            try:k,v=ch.recv(.1)
            except socket.timeout:metric();need(q.poll() is None,'ordinary child exited');continue
            if k=='ERROR':raise RuntimeError('actual synthetic child error '+str(v.get('type'))+' '+str(v.get('sqlstate')))
            need(k==kind,'unexpected authenticated IPC message');return v
    try:
        args=['/usr/bin/unshare','--net','--','/usr/bin/setpriv','--reuid',str(user.pw_uid),'--regid',str(user.pw_gid),'--clear-groups','--no-new-privs','--inh-caps=-all','--ambient-caps=-all','--bounding-set=-all',PYTHON,'-I','-B',str(HERE/'test_cross_uid_pg_ipc.py'),'--child','--user',user.pw_name,'--fd',str(b.fileno()),'--nonce',nonce,'--parent',str(os.getpid()),'--parent-gid',str(os.getgid())]
        try:q=subprocess.Popen(args,pass_fds=(b.fileno(),),stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,cwd=HERE,env={'PATH':'/usr/bin:/bin','LANG':'C.UTF-8','LC_ALL':'C.UTF-8','HOME':'/nonexistent','PGPASSFILE':'/dev/null'})
        finally:b.close()
        ch=C.Channel(a,(q.pid,user.pw_uid,user.pw_gid),nonce);ch.send('BOOT',{'mode':mode,'authorization_sha256':auth,'root_net':root_net,'socket_identity':sid})
        h=recv('HELLO');need(set(h)=={'backend_pid','connection_local','child_net','socket_identity'} and h['connection_local'] is True and h['socket_identity']==sid,'hello connection binding')
        p=C.process(q.pid);backend=C.process(h['backend_pid']);need(p['uid']==p['euid']==user.pw_uid and p['gid']==user.pw_gid and p['ppid']==os.getpid() and p['exe']==PYTHON,'root actual ordinary process')
        need(backend['uid']==backend['euid']==pg.pw_uid!=user.pw_uid and backend['gid']==pg.pw_gid and backend['ppid']==main['pid'] and backend['exe']==main['exe'] and C.same_process(main),'root actual different-UID postgres backend')
        need(h['child_net']==namespace(q.pid) and len({root_net,h['child_net'],namespace(main['pid'])})==3 and namespace(backend['pid'])==namespace(main['pid']),'actual distinct network namespaces and backend binding')
        cg=Path(f"/proc/{main['pid']}/cgroup").read_text();need(Path(f"/proc/{backend['pid']}/cgroup").read_text()==cg and sock_id(sp)==sid,'actual backend cgroup and socket binding')
        metric();ch.send('ATTEST',{'backend_pid':backend['pid'],'socket_identity':sid,'postgres_uid':pg.pw_uid,'backend_start_ticks':backend['start_ticks']})
        if mode=='readback':out=recv('READBACK')
        else:
            j=C.Journal(HERE/'state'/(marker_label+'.journal.jsonl'));state=C.CommitState(j);state.open();prepared=recv('PREPARED');metric()
            need(set(prepared)==set(C.STATE_KEYS)|{'raw_state_sha256','canonical_state_sha256','canonical_post_state_sha256'} and {k:prepared[k] for k in C.STATE_KEYS}==PROJECTION and prepared['raw_state_sha256']==prepared['canonical_state_sha256']==C.digest(EMPTY) and prepared['canonical_post_state_sha256']==C.digest(committed(auth)),'independent root prepared summary expected')
            projected=C.digest({k:prepared[k] for k in C.STATE_KEYS});bound={'authorization_sha256':auth,'prepared_sha256':C.digest(prepared),'backend_pid':backend['pid']};state.prepared({'prepared_sha256':bound['prepared_sha256'],'projection_sha256':projected})
            def verify():return G.verify_maintenance_bytes(raw,pubkey(key),now=int(time.time()),actual_machine_sha256=machine(),expected_binding=binding)
            v=verify();need(v.digest==auth and v.prepared_summary_sha256==projected,'actual root synthetic signature exact prepared binding')
            dfd=G.open_root_chain(str(reservation_dir),private_final=True)
            try:
                def reserve(summary):return G.verify_and_reserve_fixture_at(dfd,raw,pubkey(key),owner=0,now=int(time.time()),actual_machine_sha256=machine(),expected_binding=binding,prepared_summary_sha256=summary)
                marker=reservation_dir/(v.permit_id+'.json');need(rejected(lambda:reserve('0'*64)) and not marker.exists(),'prepared summary tamper denied before durable consumption')
                if decision=='CANCEL':state.abort();need(not marker.exists(),'cancel has no consumption marker');ch.send('CANCEL',bound);need(recv('ABORTED')=={'prepared_sha256':bound['prepared_sha256']},'real rollback acknowledgment')
                else:
                    need(decision=='COMMIT' and C.same_process(main) and C.same_process(backend) and sock_id(sp)==sid,'final root identity recheck');metric();v2=reserve(projected);need(v2==v,'actual exact durable reservation')
                    m=G.decode(G.secure_read_at(dfd,marker.name,owner=0,group=0,mode=0o600));need(m['permit_sha256']==auth and m['prepared_summary_sha256']==projected and m['kind']=='COMMIT_INTENT','durable marker exact bytes before commit')
                    state.intent(bound);ch.send('COMMIT',bound);need(recv('COMMITTED')=={'prepared_sha256':bound['prepared_sha256']},'actual commit acknowledgment')
            finally:os.close(dfd)
            out={'state':state,'journal':j,'prepare':prepared,'decision':decision,'marker':marker,'verified_permit':v}
        need(q.wait(timeout=8)==0,'actual ordinary child successful exit');j=None;return out,{'peak_RSS_MiB':peak,'min_available_MiB':minimum,'swap_delta_MiB':maxswap}
    except BaseException:
        if state is not None and state.state in ('PRECOMMIT_OPEN','PREPARED_UNCOMMITTED','ABORT_REQUESTED','COMMIT_INTENT_DURABLE'):state.unknown()
        raise
    finally:
        if j is not None:j.close()
        if ch is not None:ch.close()
        else:a.close()
        if q is not None and q.poll() is None:
            try:q.wait(timeout=2)
            except subprocess.TimeoutExpired:
                q.terminate()
                try:q.wait(timeout=3)
                except subprocess.TimeoutExpired:q.kill();q.wait(timeout=3)
        if backend is not None:
            until=time.monotonic()+5
            while C.same_process(backend) and time.monotonic()<until:time.sleep(.05)
            need(not C.same_process(backend),'attested backend disconnected')

def root_main(a):
    need(os.getuid()==os.geteuid()==0 and os.getgid()==0 and os.environ.get('GITHUB_ACTIONS')=='true' and os.environ.get('RUNNER_ENVIRONMENT')=='github-hosted' and Path('/proc/1/comm').read_text().strip()=='systemd','actual disposable hosted systemd root only')
    release=Path('/etc/os-release').read_text();need(re.search(r'^ID=ubuntu$',release,re.M) and re.search(r'^VERSION_ID="24\.04"$',release,re.M),'Ubuntu24.04 fixture only')
    need(a.ci_fixture_only and re.fullmatch(r't160u[0-9a-f]{12}',a.user),'explicit fixture only account')
    user=pwd.getpwnam(a.user);pg=pwd.getpwnam('postgres');need(0 not in (user.pw_uid,pg.pw_uid,user.pw_gid,pg.pw_gid) and user.pw_uid!=pg.pw_uid and user.pw_gid!=pg.pw_gid,'real different ordinary/postgres kernel identities')
    pg_bin=trusted(Path(a.pg_bin),True);need(pg_bin.parent.parent==Path('/etc') and pg_bin.parent.name.startswith('target160-pg-FIXTURE-'),'separate protected PostgreSQL installation prefix')
    exe=trusted(pg_bin/'postgres',False);initdb=trusted(pg_bin/'initdb',False);psql=trusted(pg_bin/'psql',False)
    need(command([exe,'--version']).strip()=='postgres (PostgreSQL) 16.16','exact official PostgreSQL16.16')
    need(not any((HERE/n).exists() for n in ('pgdata','socket','state')),'only fresh disposable fixture directories')
    state=HERE/'state';state.mkdir(mode=0o700);res=state/'reservations';res.mkdir(mode=0o700);d=HERE/'pgdata';s=HERE/'socket';d.mkdir(mode=0o700);s.mkdir(mode=0o755);d.chmod(0o700);s.chmod(0o755);os.chown(d,pg.pw_uid,pg.pw_gid);os.chown(s,pg.pw_uid,pg.pw_gid)
    unit='target160-crossuid-fixture-'+secrets.token_hex(8)+'.service';need(show(unit)['LoadState']=='not-found','no existing fixture service');(state/'owned-unit.txt').write_text(unit+'\n');(state/'owned-unit.txt').chmod(0o600)
    attempted=False;metrics=[];report=None
    try:
        command(['/usr/sbin/runuser','-u','postgres','--',initdb,'-D',d,'--locale=C.UTF-8','--encoding=UTF8','--auth-local=peer','--auth-host=scram-sha-256'],timeout=45)
        hba=d/'pg_hba.conf';need(hba.is_file() and hba.lstat().st_uid==pg.pw_uid,'fresh pg_hba identity');hba.write_text(f'local all postgres peer\nlocal {DB} {user.pw_name} peer\nlocal all all reject\nhost all all 0.0.0.0/0 reject\nhost all all ::/0 reject\n');hba.chmod(0o600)
        attempted=True;command(['/usr/bin/systemd-run','--unit='+unit,'--service-type=exec','--uid=postgres','--gid='+str(pg.pw_gid),'--property=PrivateNetwork=yes','--property=NoNewPrivileges=yes','--property=Restart=no',exe,'-D',d,'-k',s,'-p',str(PORT),'-c','listen_addresses=','-c','unix_socket_permissions=0777','-c','max_connections=10','-c','shared_buffers=16MB','-c','fsync=on','-c','synchronous_commit=on'])
        end=time.monotonic()+30;pidfile=d/'postmaster.pid'
        while True:
            if pidfile.exists():
                lines=pidfile.read_text().splitlines()
                if len(lines)==8 and lines[7].strip()=='ready' and (s/f'.s.PGSQL.{PORT}').exists():break
            need(time.monotonic()<end,'fresh postgres readiness timeout');time.sleep(.15)
        main=secure_pg_main(unit,pg,exe);need(lines[0]==str(main['pid']) and lines[1]==str(d) and lines[3]==str(PORT) and lines[4]==str(s) and not lines[5],'fresh isolated postmaster pidfile and TCP disabled')
        def sql(as_user,database,sql):return command(['/usr/sbin/runuser','-u',as_user,'--',psql,'-X','-w','-v','ON_ERROR_STOP=1','-h',s,'-p',str(PORT),'-U',as_user,'-d',database,'-c',sql])
        sql('postgres','postgres',f'CREATE ROLE {user.pw_name} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS');sql('postgres','postgres',f'CREATE DATABASE {DB} OWNER {user.pw_name}')
        sql(user.pw_name,DB,"CREATE TABLE attempt_fixture(id bigint PRIMARY KEY, marker text NOT NULL, permit_digest text NOT NULL CHECK(length(permit_digest)=64)); CREATE TABLE fixture_receipts(version text PRIMARY KEY,permit_digest text NOT NULL CHECK(length(permit_digest)=64)); INSERT INTO attempt_fixture VALUES(1,'fixture-baseline',repeat('0',64));")
        def run(mode,auth,**kw):
            result,m=child_call(mode,auth,unit,pg,exe,user,**kw);metrics.append(m);return result
        key=Ed25519PrivateKey.generate();raw,binding=permit(key,C.digest(PROJECTION));auth=G.sha(raw)
        need(run('readback','0'*64)==EMPTY,'actual independent prestate')
        def round_case(choice):
            x=run('transaction',auth,decision=choice,key=key,raw=raw,binding=binding,reservation_dir=res,marker_label=choice.lower());st=x['state'];j=x['journal']
            try:
                actual=run('readback','0'*64)
                if choice=='CANCEL':need(actual==EMPTY and not x['marker'].exists(),'actual prepared rollback independent readback');st.rollback_verified({'readback_sha256':C.digest(actual)})
                else:need(actual==committed(auth) and x['marker'].exists(),'actual commit independent readback');st.committed_verified({'readback_sha256':C.digest(actual)})
            except BaseException:
                if st.state in ('ABORT_REQUESTED','COMMIT_INTENT_DURABLE'):st.unknown()
                raise
            finally:j.close()
            need(C.Journal.read(j.path)[-1]['state']==st.state,'actual durable journal verification');return x
        cancelled=round_case('CANCEL');need(cancelled['state'].state=='EXACT_PRESTATE_VERIFIED','exact cancelled state')
        committed_case=round_case('COMMIT');need(committed_case['state'].state=='COMMITTED_INDEPENDENT_READBACK','exact committed state')
        fd=G.open_root_chain(str(res),private_final=True)
        try:
            need(rejected(lambda:G.verify_and_reserve_fixture_at(fd,raw,pubkey(key),owner=0,now=int(time.time()),actual_machine_sha256=machine(),expected_binding=binding,prepared_summary_sha256=C.digest(PROJECTION))),'actual durable signed permit replay refused')
        finally:os.close(fd)
        need(run('readback','0'*64)==committed(auth),'replay original single row and receipt unchanged')
        need(rejected(lambda:G.verify_maintenance()) and rejected(lambda:G.verify_runtime()),'production wrappers remain denied')
        report={'status':'PASS_ACTUAL_CROSS_UID_PG_IPC_SYNTHETIC_ONLY','ubuntu':'24.04','python':'3.12.3','postgres':'16.16','actual_systemd_postgres':True,'actual_uid_distinct':True,'fixture_ordinary_uid':user.pw_uid,'fixture_postgres_uid':pg.pw_uid,'ordinary_identity':'fresh synthetic account equivalent to ubuntu peer, not actual user account','unix_socket_peer':True,'private_network_child':True,'kernel_attestation':True,'ipc_root_scm_credentials':True,'signed_ed25519_fixture_permit':True,'actual_prepared_cancel_no_consume':True,'actual_cancel_independent_prestate':True,'actual_commit_durable_consume':True,'actual_commit_independent_readback':True,'actual_replay_rejected_and_single_row_retained':True,'actual_durable_journal':True,'full_joint_floor_unchanged_MiB':3584,'production_access':False,'production_permit_issued':False,'production_runtime_allowed':False,'full_release_accepted':False,'peak_migration_RSS_MiB':max(x['peak_RSS_MiB'] for x in metrics),'min_available_MiB':min(x['min_available_MiB'] for x in metrics),'swap_delta_MiB':max(x['swap_delta_MiB'] for x in metrics)}
    finally:
        if attempted:
            before=show(unit)
            if not (before['LoadState']=='not-found' and before['ActiveState']=='inactive' and before['MainPID']=='0'):command(['/usr/bin/systemctl','stop',unit],timeout=20)
            after=show(unit);need(after['ActiveState']=='inactive' and after['MainPID']=='0' and not (s/f'.s.PGSQL.{PORT}').exists(),'isolated postgres stopped and socket removed')
    need(report is not None,'missing successful fixture report');report['isolated_unit_stopped']=True;print(json.dumps(report,sort_keys=True),flush=True);return 0

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--child',action='store_true');p.add_argument('--ci-fixture-only',action='store_true');p.add_argument('--user',required=True);p.add_argument('--pg-bin');p.add_argument('--fd',type=int);p.add_argument('--nonce');p.add_argument('--parent',type=int);p.add_argument('--parent-gid',type=int);a=p.parse_args()
    try:sys.exit(child(a) if a.child else root_main(a))
    except Exception as e:print('FAIL_CLOSED_FIXTURE_ONLY',type(e).__name__,str(e)[:200],flush=True);sys.exit(2)
