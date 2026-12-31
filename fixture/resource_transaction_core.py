#!/usr/bin/env python3
"""Bounded credential-authenticated IPC and exact migration transaction core.
No CLI, no connect, no production authorization issuance, no service actions.
"""
from __future__ import annotations
import hashlib,json,math,os,re,signal,socket,stat,struct,threading,time
from pathlib import Path
FULL_JOINT_FLOOR=3584
RESOURCE={'start_MiB':2560,'reserve_MiB':1024,'process_tree_RSS_cap_MiB':512,'swap_delta_cap_MiB':256,'transaction_work_timeout_seconds':120}
HEX=re.compile(r'[0-9a-f]{64}'); MAX_PACKET=65536
STATE_KEYS=('catalog_sha256','table_counts','sequence_count','registered_versions','applied_count')
class Refusal(RuntimeError):pass
def need(ok,label):
    if not ok:raise Refusal(label)
def dump(x):return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=False,default=str,allow_nan=False).encode()
def digest(x):return hashlib.sha256(dump(x)).hexdigest()
def json_object(raw):
    def pairs(xs):
        d={}
        for k,v in xs:need(k not in d,'duplicate_json_key');d[k]=v
        return d
    def bad(x):raise Refusal('invalid_json_number')
    x=json.loads(raw,object_pairs_hook=pairs,parse_constant=bad);need(type(x) is dict,'json_object_required');return x

def memory():
    m={}
    for l in Path('/proc/meminfo').read_text().splitlines():
        k=l.split(':',1)[0]
        if k in ('MemAvailable','SwapTotal','SwapFree'):m[k]=int(l.split()[1])/1024
    need(set(m)=={'MemAvailable','SwapTotal','SwapFree'} and m['SwapTotal']>=m['SwapFree'],'memory_sample_fields')
    return m['MemAvailable'],m['SwapTotal']-m['SwapFree']
def finite(x):return type(x) in (float,int) and math.isfinite(x) and x>=0
def budget(*,start,available,rss,swap,elapsed):
    need(all(finite(x) for x in (start,available,rss,swap,elapsed)),'finite_resource_sample')
    need(start>=RESOURCE['start_MiB'],'resource_start_floor')
    need(available>=RESOURCE['reserve_MiB'],'memory_reserve_floor')
    need(rss<=RESOURCE['process_tree_RSS_cap_MiB'],'migration_RSS_cap')
    need(swap<=RESOURCE['swap_delta_cap_MiB'],'migration_swap_cap')
    need(elapsed<=RESOURCE['transaction_work_timeout_seconds'],'migration_wall_cap')

def process(pid):
    need(type(pid) is int and pid>1,'pid_boundary');p=Path('/proc')/str(pid)
    s=dict(l.split(':',1) for l in (p/'status').read_text().splitlines() if ':' in l)
    a=(p/'stat').read_text().rsplit(')',1)[1].split()
    return {'pid':pid,'uid':int(s['Uid'].split()[0]),'euid':int(s['Uid'].split()[1]),'gid':int(s['Gid'].split()[0]),'ppid':int(s['PPid']),'exe':str((p/'exe').resolve(strict=True)),'start_ticks':int(a[19]),'rss_MiB':int(s.get('VmRSS','0').split()[0])/1024}
def same_process(x):
    try:y=process(x['pid']);return (y['pid'],y['start_ticks'],y['uid'],y['euid'],y['ppid'],y['exe'])==(x['pid'],x['start_ticks'],x['uid'],x['euid'],x['ppid'],x['exe'])
    except (OSError,ValueError,KeyError,Refusal):return False

def make_pair():
    a,b=socket.socketpair(socket.AF_UNIX,socket.SOCK_SEQPACKET)
    for x in (a,b):x.setsockopt(socket.SOL_SOCKET,socket.SO_PASSCRED,1);x.set_inheritable(False)
    return a,b
class Channel:
    """All message credentials are kernel SCM_CREDENTIALS, never JSON claims."""
    def __init__(self,s,peer,nonce):
        need(isinstance(s,socket.socket) and s.family==socket.AF_UNIX and s.type&0xf==socket.SOCK_SEQPACKET and HEX.fullmatch(nonce) and type(peer) is tuple and len(peer)==3,'ipc_channel_shape')
        self.s=s;self.peer=peer;self.nonce=nonce;self.tx=0;self.rx=0;self.lock=threading.Lock();self.s.setsockopt(socket.SOL_SOCKET,socket.SO_PASSCRED,1)
    def send(self,kind,body):
        need(type(kind) is str and re.fullmatch('[A-Z_]{1,40}',kind) and type(body) is dict,'ipc_send_shape')
        with self.lock:
            x=dump({'version':1,'nonce':self.nonce,'sequence':self.tx+1,'kind':kind,'body':body});need(len(x)<=MAX_PACKET,'ipc_send_bound')
            need(self.s.send(x)==len(x),'ipc_partial_send');self.tx+=1
    def recv(self,timeout=None):
        self.s.settimeout(timeout)
        raw,anc,flags,_=self.s.recvmsg(MAX_PACKET+1,socket.CMSG_SPACE(struct.calcsize('3i')))
        need(raw and len(raw)<=MAX_PACKET and not flags&(socket.MSG_TRUNC|socket.MSG_CTRUNC),'ipc_packet_or_eof')
        v=[struct.unpack('3i',d) for l,t,d in anc if l==socket.SOL_SOCKET and t==socket.SCM_CREDENTIALS and len(d)==struct.calcsize('3i')]
        need(len(anc)==1 and v==[self.peer],'ipc_kernel_peer_credentials')
        m=json_object(raw);need(set(m)=={'version','nonce','sequence','kind','body'} and m['version']==1 and m['nonce']==self.nonce and type(m['sequence']) is int and m['sequence']==self.rx+1 and type(m['kind']) is str and re.fullmatch('[A-Z_]{1,40}',m['kind']) and type(m['body']) is dict,'ipc_message_binding')
        self.rx+=1;return m['kind'],m['body']
    def close(self):self.s.close()

class Journal:
    """Root-private append-only, chained and fsynced. No fabricated permits."""
    def __init__(self,p):
        p=Path(p);q=p.parent.lstat();need(p.is_absolute() and p.parent.resolve()==p.parent and stat.S_ISDIR(q.st_mode) and q.st_uid==os.geteuid()==0 and stat.S_IMODE(q.st_mode)==0o700,'root_private_journal_parent')
        self.fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600);self.path=p;self.seq=0;self.previous='0'*64
        d=os.open(p.parent,os.O_DIRECTORY|os.O_RDONLY);os.fsync(d);os.close(d)
    def append(self,state,detail=None):
        self.seq+=1;d={'seq':self.seq,'previous_sha256':self.previous,'state':state,'wall_epoch_ms':time.time_ns()//1000000,'detail':detail or {}}
        h=digest(d);packet=dump({**d,'sha256':h})+b'\n';need(os.write(self.fd,packet)==len(packet),'durable_journal_short_write');os.fsync(self.fd);self.previous=h;return h
    def close(self):os.close(self.fd)
    @staticmethod
    def read(p):
        p=Path(p);st=p.lstat();need(p.resolve()==p and st.st_uid==0 and stat.S_ISREG(st.st_mode) and st.st_nlink==1 and stat.S_IMODE(st.st_mode)==0o600 and st.st_size<=2*1024*1024,'journal_identity')
        last='0'*64;seq=0;rows=[]
        for l in p.read_bytes().splitlines():
            d=json_object(l);h=d.pop('sha256');seq+=1;need(d.get('seq')==seq and d.get('previous_sha256')==last and digest(d)==h,'journal_hash_chain');last=h;rows.append({**d,'sha256':h})
        need(rows,'journal_empty');return rows

class CommitState:
    def __init__(self,journal):self.state='NOT_STARTED';self.j=journal
    def go(self,pre,now,body=None):
        need(self.state in pre,'commit_state_transition');self.j.append(now,body);self.state=now
    def open(self):self.go({'NOT_STARTED'},'PRECOMMIT_OPEN')
    def prepared(self,body):self.go({'PRECOMMIT_OPEN'},'PREPARED_UNCOMMITTED',body)
    def abort(self):self.go({'PRECOMMIT_OPEN','PREPARED_UNCOMMITTED'},'ABORT_REQUESTED')
    def intent(self,body):self.go({'PREPARED_UNCOMMITTED'},'COMMIT_INTENT_DURABLE',body)
    def rollback_verified(self,body):self.go({'ABORT_REQUESTED','PRECOMMIT_OPEN','PREPARED_UNCOMMITTED','PRECOMMIT_OUTCOME_UNVERIFIED'},'EXACT_PRESTATE_VERIFIED',body)
    def committed_verified(self,body):self.go({'COMMIT_INTENT_DURABLE','COMMIT_OUTCOME_UNKNOWN'},'COMMITTED_INDEPENDENT_READBACK',body)
    def unknown(self):
        if self.state=='COMMIT_INTENT_DURABLE':self.go({'COMMIT_INTENT_DURABLE'},'COMMIT_OUTCOME_UNKNOWN')
        else:self.go({'PRECOMMIT_OPEN','PREPARED_UNCOMMITTED','ABORT_REQUESTED'},'PRECOMMIT_OUTCOME_UNVERIFIED')
    @property
    def may_resume_old(self):return self.state=='EXACT_PRESTATE_VERIFIED'

def canonical_local(c):
    c.execute("SET LOCAL timezone='UTC'");c.execute("SET LOCAL DateStyle='ISO, MDY'");c.execute("SET LOCAL extra_float_digits=3")
    r=c.execute("SELECT current_setting('TimeZone') timezone,current_setting('DateStyle') datestyle,current_setting('extra_float_digits') extra_float_digits,current_setting('server_encoding') server_encoding").fetchone()
    need(dict(r)=={'timezone':'UTC','datestyle':'ISO, MDY','extra_float_digits':'3','server_encoding':'UTF8'},'transaction_canonical_GUC_mismatch')
def role_strict(c):
    r=c.execute("""SELECT rolsuper,rolcreatedb,rolcreaterole,rolreplication,rolbypassrls,
    pg_has_role(current_user,'pg_read_all_settings','MEMBER') settings_member,pg_has_role(current_user,'pg_monitor','MEMBER') monitor_member,
    pg_has_role(current_user,'pg_read_all_data','MEMBER') read_all_member,pg_has_role(current_user,'pg_write_all_data','MEMBER') write_all_member FROM pg_roles WHERE rolname=current_user""").fetchone()
    need(r and len(r)==9 and all(v is False for v in r.values()),'ordinary_role_no_elevated_privileges')
def read_pair(F,c,scripts,database):
    def one(canonical):
        F.begin(c,readonly=True)
        try:
            need(c.execute("SELECT current_setting('transaction_read_only') ro").fetchone()['ro']=='on','readonly_state_required')
            role_strict(c)
            if canonical:canonical_local(c)
            return F.digest(F.state(c,scripts,database,True))
        finally:c.rollback()
    return {'raw':one(False),'canonical':one(True)}

def prepare_transaction(F,source,c,*,database,expected_raw,expected_canonical,authorization_sha256,deadline,cancelled):
    """Same exact established clone transaction body; no COMMIT path here."""
    need(F.PRODUCTION_MIGRATION_ALLOWED is False and c.autocommit is True and all(type(x) is str and HEX.fullmatch(x) for x in (expected_raw,expected_canonical,authorization_sha256)),'closed_frozen_lock_and_state_hashes')
    need(type(deadline) in (int,float) and math.isfinite(deadline) and time.monotonic()<deadline<=time.monotonic()+RESOURCE['transaction_work_timeout_seconds'],'transaction_deadline_cap')
    def tick():
        need(not cancelled.is_set(),'cancelled_precommit');remain=deadline-time.monotonic();need(remain>0,'transaction_work_timeout')
        c.execute("SELECT set_config('statement_timeout',%s,true)",(str(max(1,int(remain*1000)))+'ms',))
    scripts=F.ddl(source);sqls=F.normalized_ddl(source,scripts)
    F.begin(c)
    try:
        tick();role_strict(c);F.guard(c,database,quiet=True);F.locked(c,F.catalog(c));tick()
        raw=F.state(c,scripts,database,True);need(F.digest(raw)==expected_raw,'raw_locked_state_changed')
        canonical_local(c);tick();actual=F.state(c,scripts,database,True);need(F.digest(actual)==expected_canonical,'canonical_locked_state_changed')
        pre=actual['snapshot'];prior={x['version']:x for x in actual['receipts']}
        for version in actual['pending']:
            tick();c.execute(sqls[version],prepare=False)
            c.execute('INSERT INTO target160_schema_migrations(version,sql_sha256,authorization_sha256) VALUES(%s,%s,%s)',(version,F.PIN[version],authorization_sha256))
        tick();post=F.state(c,scripts,database,True);need(not post['pending'],'incomplete_registered_chain')
        receipts={x['version']:x for x in post['receipts']};need(all(receipts[k]==v for k,v in prior.items()),'prior_receipt_changed')
        need(all(post['snapshot']['tables'].get(k)==v for k,v in pre['tables'].items() if k!='target160_schema_migrations'),'existing_rows_changed')
        need(all(post['snapshot']['sequences'].get(k)==v for k,v in pre['sequences'].items()),'existing_sequences_changed')
        rows=c.execute("SELECT version,trim(sql_sha256) sql_sha256,trim(authorization_sha256) authorization_sha256,applied_by FROM target160_schema_migrations ORDER BY version").fetchall()
        need(len(rows)==13 and [x['version'] for x in rows]==list(F.PIN) and all(x['sql_sha256']==F.PIN[x['version']] and x['applied_by']=='ubuntu' and HEX.fullmatch(x['authorization_sha256']) for x in rows),'actual_precommit_thirteen_receipts')
        need(all(x['authorization_sha256']==authorization_sha256 for x in rows if x['version'] in actual['pending']),'new_rows_bound_authorization')
        F.guard(c,database,quiet=True);tick()
        return {'catalog_sha256':post['snapshot']['catalog_sha256'],'table_counts':{k:v['rows'] for k,v in post['snapshot']['tables'].items()},'sequence_count':len(post['snapshot']['sequences']),'registered_versions':list(F.PIN),'applied_count':len(actual['pending']),'raw_state_sha256':expected_raw,'canonical_state_sha256':expected_canonical,'canonical_post_state_sha256':F.digest(post)},scripts
    except BaseException:c.rollback();raise
